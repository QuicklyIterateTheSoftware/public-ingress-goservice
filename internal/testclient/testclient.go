// Package testclient is a small claiming service for the story tests: the
// client side of the registration API (contract C3), dialling the public
// port with ALPN public-ingress/1 and a workload certificate. The real client is
// public-ingress-golib. Test support only.
package testclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"qits.wohlben.eu/public-ingress-golib"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
)

// Client is one session to one public-ingress task.
type Client struct {
	instance string
	Session  *yamux.Session
	control  net.Conn
	replies  chan register.Message
	statuses chan register.StatusMessage
	server   *http.Server
	served   chan struct{}

	mu      sync.Mutex
	revoked []register.Message
}

// Options say how to dial.
type Options struct {
	Addr       string
	Cert       tls.Certificate
	Roots      *x509.CertPool
	ServerName string
	// ALPN overrides the protocol offered; default public-ingress/1.
	ALPN []string
	// Chain is sent after Cert's own certificate (an intermediate).
	Chain [][]byte
	// Instance is sent in claim as the task's name.
	Instance string
}

// Dial connects, opens the control stream and starts reading it.
func Dial(t testing.TB, o Options) (*Client, error) {
	t.Helper()
	alpn := o.ALPN
	if alpn == nil {
		alpn = []string{register.ALPN}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", o.Addr, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      o.Roots,
		ServerName:   o.ServerName,
		Certificates: []tls.Certificate{withChain(o.Cert, o.Chain)},
		NextProtos:   alpn,
	})
	if err != nil {
		return nil, err
	}
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	sess, err := yamux.Client(conn, cfg)
	if err != nil {
		return nil, err
	}
	control, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	c := &Client{instance: o.Instance, Session: sess, control: control, replies: make(chan register.Message, 16),
		statuses: make(chan register.StatusMessage, 1), served: make(chan struct{})}
	go c.read()
	t.Cleanup(func() { _ = sess.Close() })
	return c, nil
}

func (c *Client) read() {
	defer close(c.replies)
	s := bufio.NewScanner(c.control)
	s.Buffer(nil, 16<<20) // a status is one long line
	for s.Scan() {
		var m register.Message
		if json.Unmarshal(s.Bytes(), &m) != nil {
			return
		}
		if m.Op == publicingress.OpRevoked || m.Op == publicingress.OpGoaway {
			c.mu.Lock()
			c.revoked = append(c.revoked, m)
			c.mu.Unlock()
			continue
		}
		if m.Op == publicingress.OpStatus {
			var st register.StatusMessage
			if json.Unmarshal(s.Bytes(), &st) != nil {
				return
			}
			c.statuses <- st
			continue
		}
		c.replies <- m
	}
}

// Revoked is every `revoked` and `goaway` message received.
func (c *Client) Revoked() []register.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]register.Message(nil), c.revoked...)
}

func (c *Client) send(m register.Message) error {
	raw, _ := json.Marshal(m)
	_, err := c.control.Write(append(raw, '\n'))
	return err
}

// Send sends one control line and waits for no answer (the issuer lines of
// public-138 have none).
func (c *Client) Send(m register.Message) error { return c.send(m) }

// SendRaw sends line as it is, a newline added.
func (c *Client) SendRaw(line string) error {
	_, err := c.control.Write([]byte(line + "\n"))
	return err
}

// Claim sends a claim and returns the answer.
func (c *Client) Claim(prefixes ...string) (register.Message, error) {
	if err := c.send(register.Message{Op: publicingress.OpClaim, Prefixes: prefixes, Service: "test", Version: "0", Instance: c.instance}); err != nil {
		return register.Message{}, err
	}
	select {
	case m, ok := <-c.replies:
		if !ok {
			return register.Message{}, errors.New("the control stream closed")
		}
		return m, nil
	case <-time.After(15 * time.Second):
		return register.Message{}, errors.New("no answer to the claim")
	}
}

// Status asks for the status and returns the answer, or an error when none
// comes within d: an ingress that does not answer this application says
// nothing.
func (c *Client) Status(d time.Duration) (register.Status, error) {
	if err := c.send(register.Message{Op: publicingress.OpStatus}); err != nil {
		return register.Status{}, err
	}
	select {
	case m := <-c.statuses:
		return m.Status, nil
	case <-c.Session.CloseChan():
		return register.Status{}, errors.New("the session closed")
	case <-time.After(d):
		return register.Status{}, errors.New("no answer to status")
	}
}

// ClaimAs claims with another instance label from now on.
func (c *Client) ClaimAs(instance string, prefixes ...string) (register.Message, error) {
	c.instance = instance
	return c.Claim(prefixes...)
}

// Serve answers every stream public-ingress opens with handler.
func (c *Client) Serve(handler http.Handler) {
	c.server = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	ln := newListener(c.Session)
	go func() {
		_ = c.server.Serve(ln)
		close(c.served)
	}()
}

// listener hands the session's streams to http.Server. Its Close stops
// accepting and leaves the session open, so Shutdown can drain the running
// requests: closing a yamux session resets every stream.
type listener struct {
	sess    *yamux.Session
	streams chan net.Conn
	done    chan struct{}
	once    sync.Once
}

func newListener(sess *yamux.Session) *listener {
	l := &listener{sess: sess, streams: make(chan net.Conn), done: make(chan struct{})}
	go func() {
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				l.Close()
				return
			}
			select {
			case l.streams <- st:
			case <-l.done:
				_ = st.Close()
				return
			}
		}
	}()
	return l
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case st := <-l.streams:
		return st, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *listener) Addr() net.Addr { return l.sess.Addr() }

// Release sends `release`, lets the running requests finish, then closes the
// session: what a claiming service does on shutdown.
func (c *Client) Release(ctx context.Context) error {
	if err := c.send(register.Message{Op: publicingress.OpRelease}); err != nil {
		return err
	}
	// Give public-ingress the release before the listener stops accepting.
	time.Sleep(100 * time.Millisecond)
	var err error
	if c.server != nil {
		err = c.server.Shutdown(ctx)
	}
	_ = c.Session.Close()
	return err
}

func withChain(c tls.Certificate, chain [][]byte) tls.Certificate {
	if len(chain) == 0 || len(c.Certificate) == 0 {
		return c
	}
	c.Certificate = append([][]byte{c.Certificate[0]}, chain...)
	return c
}
