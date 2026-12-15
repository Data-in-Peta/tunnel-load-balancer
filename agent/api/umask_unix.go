// Organization: Data in Peta
// Author: Arpana Shrivastva

//go:build !windows

package agent

import "syscall"

func umask(m int) int { return syscall.Umask(m) }
