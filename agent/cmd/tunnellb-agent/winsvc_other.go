// Organization: Data in Peta
// Author: Arpana Shrivastva

//go:build !windows

package main

import (
	"context"
	"errors"
	"io"
	"os"
)

var errNotWindows = errors.New("Windows only; on Linux use the systemd unit (agent/deploy/systemd/tunnellb-agent.service)")

func isService() bool                                  { return false }
func runService(run func(context.Context) error) error { return errNotWindows }
func serviceLogWriter(string) io.Writer                { return os.Stderr }
func installService(string) error                      { return errNotWindows }
func uninstallService() error                          { return errNotWindows }
func controlService(bool) error                        { return errNotWindows }
