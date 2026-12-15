// Organization: Data in Peta
// Author: Arpana Shrivastva

//go:build !windows

package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// matchOwner gives path the owner of dir when root writes it: the agent
// service runs as its own user and must read what `sudo tunnellb-agent
// gui-password` (or tlb-set-gui-admin-password) wrote into its state dir.
func matchOwner(path, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}
	return os.Chown(path, int(st.Uid), int(st.Gid))
}

// FixOwnership hands what root just wrote (config file, identities and
// state under state_dir) to the agent service's user, the owner of
// state_dir. A no-op unless root, or when state_dir is root's own.
func FixOwnership(c *Config, cfgPath string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(c.StateDir)
	if err != nil {
		return nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}
	uid, gid := int(st.Uid), int(st.Gid)
	fix := func(p string) error {
		if fi, err := os.Lstat(p); err == nil {
			if s, ok := fi.Sys().(*syscall.Stat_t); ok && s.Uid == 0 && fi.Mode()&os.ModeSymlink == 0 {
				return os.Chown(p, uid, gid)
			}
		}
		return nil
	}
	if err := filepath.WalkDir(c.StateDir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		return fix(p)
	}); err != nil {
		return err
	}
	if cfgPath != "" {
		return fix(cfgPath)
	}
	return nil
}
