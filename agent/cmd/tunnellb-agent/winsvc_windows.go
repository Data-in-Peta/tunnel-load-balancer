// Organization: Data in Peta
// Author: Arpana Shrivastva

//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	svcName    = "TunnelLBAgent"
	svcDisplay = "TunnelLB Agent"
	svcDesc    = "Publishes configured local services through an outbound encrypted tunnel to the TunnelLB server."
)

// isService reports whether the process was started by the Service Control Manager.
func isService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct{ run func(context.Context) error }

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	elog, _ := eventlog.Open(svcName)
	if elog != nil {
		elog.Info(1, "TunnelLB agent started")
		defer elog.Close()
	}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				if elog != nil {
					elog.Info(2, "TunnelLB agent stopped")
				}
				return false, 0
			}
		case err := <-done:
			cancel()
			if err != nil {
				if elog != nil {
					elog.Error(3, "TunnelLB agent failed: "+err.Error())
				}
				return true, 1 // non-zero exit triggers the recovery actions
			}
			return false, 0
		}
	}
}

// runService runs under the SCM until stopped.
func runService(run func(context.Context) error) error {
	return svc.Run(svcName, &handler{run: run})
}

// serviceLogWriter returns a size-rotated log file for service mode.
func serviceLogWriter(path string) io.Writer {
	if path == "" {
		path = filepath.Join(os.Getenv("ProgramData"), "TunnelLB", "agent.log")
	}
	os.MkdirAll(filepath.Dir(path), 0o700)
	return &rotating{path: path, max: 10 << 20, keep: 3}
}

type rotating struct {
	mu   sync.Mutex
	path string
	max  int64
	keep int
	f    *os.File
	size int64
}

func (r *rotating) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		f, err := os.OpenFile(r.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		fi, _ := f.Stat()
		r.f, r.size = f, fi.Size()
	}
	if r.size+int64(len(p)) > r.max {
		r.f.Close()
		for i := r.keep - 1; i >= 1; i-- {
			os.Rename(fmt.Sprintf("%s.%d", r.path, i), fmt.Sprintf("%s.%d", r.path, i+1))
		}
		os.Rename(r.path, r.path+".1")
		f, err := os.OpenFile(r.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		r.f, r.size = f, 0
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// installService registers the agent with the SCM. It runs as the
// unprivileged LocalService account; the state folder is restricted to
// SYSTEM, Administrators and LocalService.
func installService(cfgPath string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Join(os.Getenv("ProgramData"), "TunnelLB")
	os.MkdirAll(dir, 0o700)
	if out, err := exec.Command("icacls", dir, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", // SYSTEM
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F", // Administrators
		"/grant:r", "*S-1-5-19:(OI)(CI)M", // LOCAL SERVICE
	).CombinedOutput(); err != nil {
		return fmt.Errorf("icacls: %v: %s", err, out)
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(svcName); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists", svcName)
	}
	s, err := m.CreateService(svcName, exe, mgr.Config{
		DisplayName:      svcDisplay,
		Description:      svcDesc,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ServiceStartName: `NT AUTHORITY\LocalService`,
	}, "run", "-config", cfgPath)
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400)
	eventlog.InstallAsEventCreate(svcName, eventlog.Error|eventlog.Warning|eventlog.Info)
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	if err != nil {
		return fmt.Errorf("service %s not installed", svcName)
	}
	defer s.Close()
	s.Control(svc.Stop)
	eventlog.Remove(svcName)
	return s.Delete()
}

func controlService(start bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	if err != nil {
		return fmt.Errorf("service %s not installed", svcName)
	}
	defer s.Close()
	if start {
		return s.Start()
	}
	_, err = s.Control(svc.Stop)
	return err
}
