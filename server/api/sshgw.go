// Organization: Data in Peta
// Author: Arpana Shrivastva

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/Data-in-Peta/tunnel-load-balancer/server/api/logdb"
)

// sshGateway is an SSH jump host in front of a service's SSH endpoint.
// Users log in to the gateway with the service's gateway user and password
// (set by the agent), then the gateway forwards their direct-tcpip channel
// (ssh -J / -W) through a tunnel to the service. The service's own SSH
// server still asks for its own login; the gateway never sees it.
type sshGateway struct {
	g      *gateway
	signer ssh.Signer
	conns  sync.WaitGroup
}

// The host key lives in the data directory and is created once.
func newSSHGateway(g *gateway) (*sshGateway, error) {
	path := filepath.Join(g.s.cfg.DataDir, "ssh_host_ed25519_key")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return nil, gerr
		}
		blk, merr := ssh.MarshalPrivateKey(priv, "tunnellb gateway")
		if merr != nil {
			return nil, merr
		}
		b = pem.EncodeToMemory(blk)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, fmt.Errorf("ssh host key: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("ssh host key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("ssh host key %s: %w", path, err)
	}
	return &sshGateway{g: g, signer: signer}, nil
}

// Fingerprint is shown in the GUI so users can verify the host key.
func (sg *sshGateway) Fingerprint() string { return ssh.FingerprintSHA256(sg.signer.PublicKey()) }

func (sg *sshGateway) config(ep *endpoint, remote string) *ssh.ServerConfig {
	s := sg.g.s
	ip, _ := splitHostPort(remote)
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  3,
		ServerVersion: "SSH-2.0-TunnelLB",
		PasswordCallback: func(cm ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			acct := ep.svc + "/" + cm.User()
			if blocked, _ := sshThrottle.Blocked(ip, acct); blocked {
				return nil, errors.New("too many failed logins; try later")
			}
			user, hash, err := s.st.ServiceSSH(ep.ServiceID)
			ok := err == nil && user != "" && hash != "" &&
				subtle.ConstantTimeCompare([]byte(user), []byte(cm.User())) == 1 &&
				bcrypt.CompareHashAndPassword([]byte(hash), pw) == nil
			if !ok {
				sshThrottle.Failed(ip, acct)
				s.tx(logdb.TransactionRow{TS: logdb.TS(time.Now()), Kind: "ssh", Service: ep.svc, ClientIP: ip,
					ClientPort: portNum(remote), Result: "auth_failed", Error: "gateway login failed for user " + cm.User()}, nil)
				return nil, errors.New("login failed")
			}
			sshThrottle.Succeeded(acct)
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(sg.signer)
	return cfg
}

func portNum(addr string) uint16 {
	_, p := splitHostPort(addr)
	return p
}

func (sg *sshGateway) serveConn(ctx context.Context, c net.Conn, ep *endpoint) {
	remote := c.RemoteAddr().String()
	c.SetDeadline(time.Now().Add(30 * time.Second)) // handshake + login
	sc, chans, reqs, err := ssh.NewServerConn(c, sg.config(ep, remote))
	if err != nil {
		c.Close()
		return
	}
	c.SetDeadline(time.Time{})
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	go func() {
		select {
		case <-ctx.Done():
			sc.Close()
		case <-func() chan struct{} { d := make(chan struct{}); go func() { sc.Wait(); close(d) }(); return d }():
		}
	}()
	for nc := range chans {
		switch nc.ChannelType() {
		case "direct-tcpip":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(creqs)
			go sg.g.relay(ctx, ch, remote, sc.LocalAddr().String(), ep.svc, "ssh", sc.User())
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go sg.usage(ch, creqs, ep, sc.User())
		default:
			nc.Reject(ssh.UnknownChannelType, "only jump-host forwarding (ssh -J) is offered")
		}
	}
}

// usage answers an interactive login with how to use the jump host.
func (sg *sshGateway) usage(ch ssh.Channel, reqs <-chan *ssh.Request, ep *endpoint, user string) {
	defer ch.Close()
	host := sg.g.s.publicName()
	port := strconv.Itoa(ep.Port)
	msg := fmt.Sprintf("\r\nTunnelLB SSH gateway for service %q.\r\n"+
		"This login only opens the way; connect to the service through it:\r\n\r\n"+
		"    ssh -J %s@%s:%s <service-user>@%s\r\n\r\n", ep.svc, user, host, port, ep.svc)
	timeout := time.After(10 * time.Second)
	for {
		select {
		case req, ok := <-reqs:
			if !ok {
				return
			}
			switch req.Type {
			case "pty-req", "env", "window-change":
				req.Reply(req.Type != "env", nil)
			case "shell", "exec":
				req.Reply(true, nil)
				ch.Write([]byte(msg))
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
				return
			default:
				req.Reply(false, nil)
			}
		case <-timeout:
			return
		}
	}
}
