// Organization: Data in Peta
// Author: Arpana Shrivastva

//go:build !windows

package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
)

func defaultLocalAPI(c *Config) string { return filepath.Join(c.StateDir, "agent.sock") }

func listenLocal(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Remove a stale socket, but never a socket another agent is serving.
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return nil, errors.New("another agent is already serving " + path)
	}
	os.Remove(path)
	old := umask(0o117)
	ln, err := net.Listen("unix", path)
	umask(old)
	if err != nil {
		return nil, err
	}
	os.Chmod(path, 0o660)
	return ln, nil
}

func dialLocal(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

func statFile(p string) (os.FileInfo, error) { return os.Stat(p) }
