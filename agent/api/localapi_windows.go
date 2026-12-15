// Organization: Data in Peta
// Author: Arpana Shrivastva

//go:build windows

package agent

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/Microsoft/go-winio"
)

// Only SYSTEM and the Administrators group may open the pipe.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

func defaultLocalAPI(c *Config) string { return `\\.\pipe\tunnellb-agent` }

func listenLocal(path string) (net.Listener, error) {
	return winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: pipeSDDL, InputBufferSize: 65536, OutputBufferSize: 65536})
}

func dialLocal(ctx context.Context, path string) (net.Conn, error) {
	t := 10 * time.Second
	return winio.DialPipe(path, &t)
}

func statFile(p string) (os.FileInfo, error) { return os.Stat(p) }
