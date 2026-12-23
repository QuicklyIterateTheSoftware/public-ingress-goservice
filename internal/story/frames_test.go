package story_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
)

// A service with a valid certificate that sends broken, forged or endless
// yamux frames harms only its own session: another project's requests are all
// served meanwhile, and every place comes back. Each case runs on a session
// that claimed nothing, and on one with requests running. From the security
// review of qits-5007.
func TestHostileFramesHarmNoOtherProject(t *testing.T) {
	rep := func(n int, f func(i int) []byte) []byte {
		var out []byte
		for i := range n {
			out = append(out, f(i)...)
		}
		return out
	}
	const rst, fin, ack, goaway = 8, 4, 2, 3
	badVersion := frame(yamuxData, 0, 1, 0)
	badVersion[0] = 7
	cases := []struct {
		name string
		b    []byte
		ends bool // the session has to end
	}{
		{"nothing wrong", frame(yamuxWindow, 0, 1, 1), false}, // the control: its session has to go on
		{"another version", badVersion, true},
		{"an unknown type", frame(9, 0, 1, 0), true},
		{"all bits set", append([]byte{0xff, 0xff}, bytes.Repeat([]byte{0xff}, 10)...), true},
		{"half a header", []byte{0, 0, 0}, false},
		{"windows past 32 bits on the control stream", rep(1000, func(int) []byte { return frame(yamuxWindow, 0, 1, 0xffffffff) }), false},
		{"windows past 32 bits on request streams", rep(200, func(i int) []byte { return frame(yamuxWindow, ack, uint32(2*(i%20+1)), 0xffffffff) }), false},
		{"4 GiB for an unknown stream", frame(yamuxData, 0, 999, 0xffffffff), false},
		{"4 GiB for the control stream", frame(yamuxData, 0, 1, 0xffffffff), true},
		{"SYN of stream 0", frame(yamuxWindow, yamuxSYN, 0, 0), true},
		{"SYN of the server's stream", frame(yamuxWindow, yamuxSYN, 2, 0), true},
		{"5000 SYN", rep(5000, func(i int) []byte { return frame(yamuxWindow, yamuxSYN, uint32(2*i+3), 0) }), true},
		{"RST of the control stream", frame(yamuxWindow, rst, 1, 0), true},
		{"FIN of the control stream twice", rep(2, func(int) []byte { return frame(yamuxWindow, fin, 1, 0) }), true},
		{"every flag", rep(40, func(i int) []byte { return frame(yamuxWindow, 0xfffe, uint32(i), 0) }), false},
		{"RST of request streams", rep(40, func(i int) []byte { return frame(yamuxWindow, rst, uint32(2*i), 0) }), false},
		{"FIN of request streams", rep(40, func(i int) []byte { return frame(yamuxWindow, fin|ack, uint32(2*i), 0) }), false},
		{"5000 answers to no ping", rep(5000, func(i int) []byte { return frame(yamuxPing, ack, 0, uint32(i)) }), false},
		{"5000 goaway", rep(5000, func(int) []byte { return frame(goaway, 0, 0, 0) }), false},
		{"goaway with an error", frame(goaway, 0, 0, 1), true},
		{"goaway with an unknown code", frame(goaway, 0, 0, 99), true},
		{"a control line of 200 000 bytes", append(frame(yamuxData, 0, 1, 200000), bytes.Repeat([]byte{'a'}, 200000)...), true},
	}
	app := func(i int, claimed bool) string { return fmt.Sprintf("evil-%d-%v", i, claimed) }
	evil := claims.Host{Host: nodesHost, Project: "nodes"}
	for i := range cases {
		for _, claimed := range []bool{false, true} {
			evil.Endpoints = append(evil.Endpoints, claims.Endpoint{Path: "/" + app(i, claimed), Principal: "application:" + app(i, claimed)})
		}
	}
	e := start(t, options{claims: []claims.Endpoint{{Path: "/ok", Principal: githost}}, more: []claims.Host{evil}, sharedSources: true})
	honest := e.dial(t, "qits-githost-goservice")
	honest.Serve(echo("honest"))
	mustClaim(t, honest, "/ok")

	// The other project, asked all the time.
	stop, asked := make(chan struct{}), make(chan int)
	go func() {
		c, n := e.client(publicHost, true, nil), 0
		c.Timeout = 5 * time.Second
		for ; ; n++ {
			select {
			case <-stop:
				asked <- n
				return
			case <-time.After(5 * time.Millisecond):
			}
			res, err := c.Get(e.publicURL + "/ok")
			if err != nil {
				t.Errorf("the other project, request %d: %v", n, err)
				continue
			}
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode != 200 {
				t.Errorf("the other project, request %d: %d", n, res.StatusCode)
			}
		}
	}()

	_, port, _ := net.SplitHostPort(e.addr)
	var wg sync.WaitGroup
	for i, tc := range cases {
		for _, claimed := range []bool{false, true} {
			path := "/" + app(i, claimed)
			cert := e.anchors.Application(t, envName, app(i, claimed))
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := tls.Dial("tcp", e.addr, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.publicCA.Pool(), ServerName: nodesHost,
					Certificates: []tls.Certificate{cert}, NextProtos: []string{register.ALPN}})
				if err != nil {
					t.Errorf("%s: %v", tc.name, err)
					return
				}
				defer c.Close()
				ended := make(chan struct{})
				go func() { _, _ = io.Copy(io.Discard, c); close(ended) }()
				_, _ = c.Write(frame(yamuxWindow, yamuxSYN, 1, 0))
				var asking sync.WaitGroup
				if claimed {
					line, _ := json.Marshal(register.Message{Op: "claim", Prefixes: []string{path}, Service: "x"})
					line = append(line, '\n')
					_, _ = c.Write(append(frame(yamuxData, 0, 1, uint32(len(line))), line...))
					time.Sleep(150 * time.Millisecond)
					cl := e.client(nodesHost, false, nil)
					cl.Timeout = 2 * time.Second
					for range 3 {
						asking.Add(1)
						go func() {
							defer asking.Done()
							if res, err := cl.Get("https://" + nodesHost + ":" + port + path); err == nil {
								res.Body.Close()
							}
						}()
					}
					time.Sleep(100 * time.Millisecond)
				}
				_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Write(tc.b)
				if tc.ends {
					select {
					case <-ended:
					case <-time.After(3 * time.Second):
						t.Errorf("%s (claimed: %v): the session went on", tc.name, claimed)
					}
				} else if i == 0 {
					select {
					case <-ended:
						t.Errorf("%s (claimed: %v): the session ended", tc.name, claimed)
					case <-time.After(3 * time.Second):
					}
				}
				asking.Wait()
			}()
		}
	}
	wg.Wait()
	close(stop)
	if n := <-asked; n < 50 {
		t.Errorf("the other project was asked only %d times", n)
	}
	for end := time.Now().Add(10 * time.Second); e.handler.InUse() > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d places did not come back", e.handler.InUse())
		}
	}
}
