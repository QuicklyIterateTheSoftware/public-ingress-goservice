package story_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
)

// Four addresses that begin small bodies and never end them hold no places, on one session with one path or with two.
func TestSlowSmallBodiesHoldNoPlace(t *testing.T) {
	t.Parallel()
	e := start(t, options{maxRequests: 64, claims: []claims.Endpoint{{Principal: onboarding, Path: "/join"}, {Principal: onboarding, Path: "/nodes/api/agent"}}})
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(io.LimitReader(r.Body, 4097))
		w.WriteHeader(http.StatusNoContent)
	}))
	mustClaim(t, c, "/join", "/nodes/api/agent")
	slowBodies(t, e, 24, 1, false, func(k int) (string, string) {
		if k%2 == 0 {
			return http.MethodPut, "/nodes/api/agent/report"
		}
		return http.MethodPost, "/join"
	})
	othersAreServed(t, e)
}

// slowBodies sends requests from four addresses, atOnce of each all the time, that begin a body with size bytes and
// then wait.
func slowBodies(t *testing.T, e *env, atOnce, size int, h2 bool, call func(k int) (method, path string)) {
	for a := range 4 {
		client := fromClient(e, fmt.Sprintf("127.0.0.%d", 10+a))
		client.Transport.(*http.Transport).ForceAttemptHTTP2 = h2
		for k := range atOnce {
			method, path := call(k)
			go func() {
				for t.Context().Err() == nil {
					ctx, stop := context.WithTimeout(t.Context(), 9*time.Second)
					pr, pw := io.Pipe()
					go func() { _, _ = pw.Write(make([]byte, size)); <-ctx.Done(); _ = pw.CloseWithError(ctx.Err()) }()
					r, _ := http.NewRequestWithContext(ctx, method, e.publicURL+path, pr)
					if res, err := client.Do(r); err == nil {
						_ = res.Body.Close()
					}
					if !h2 {
						<-ctx.Done() // the connection stays open
					}
					stop()
				}
			}()
		}
	}
	time.Sleep(2 * time.Second)
}

func othersAreServed(t *testing.T, e *env) {
	t.Helper()
	got := map[int]int{}
	for i := range 24 {
		time.Sleep(500 * time.Millisecond)
		got[e.getFrom(fmt.Sprintf("127.0.0.%d", 100+i), "/nodes/api/agent/peers")]++
	}
	if got[http.StatusNoContent] != 24 {
		t.Errorf("the others got %v", got)
	}
}

// A body that is large enough for a place and then waits gives it back once the service has answered: with HTTP/1.1,
// where closing the body waits for a read of it, and with HTTP/2, where the next requests come so fast that the
// session's streams are all in use.
func TestAnAnsweredRequestGivesItsPlaceBack(t *testing.T) {
	t.Parallel()
	for name, h2 := range map[string]bool{"HTTP/1.1": false, "HTTP/2": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, options{maxRequests: 64, claims: []claims.Endpoint{{Principal: onboarding, Path: "/join"}, {Principal: onboarding, Path: "/nodes/api/agent"}}})
			c := e.dial(t, "qits-onboarding-service")
			c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(io.LimitReader(r.Body, 4097))
				w.WriteHeader(http.StatusNoContent)
			}))
			mustClaim(t, c, "/join", "/nodes/api/agent")
			slowBodies(t, e, 12, 9000, h2, func(int) (string, string) { return http.MethodPost, "/join" })
			othersAreServed(t, e)
		})
	}
}

// A connection goes on after a request whose service did not wait for the end of the body.
func TestAnEarlyAnswerArrives(t *testing.T) {
	t.Parallel()
	e := start(t, options{})
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	mustClaim(t, c, "/githost/public")
	for address, h2 := range map[string]bool{"127.0.0.8": false, "127.0.0.9": true} {
		client := fromClient(e, address)
		client.Transport.(*http.Transport).ForceAttemptHTTP2 = h2
		for i := range 60 { // up to 17 701 bytes, and below the rate of one address
			res, err := client.Post(e.publicURL+"/githost/public/x", "text/plain", strings.NewReader(strings.Repeat("x", 1+i*300)))
			if err != nil {
				t.Fatalf("HTTP/2 %v, %d bytes: %v", h2, 1+i*300, err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Fatalf("HTTP/2 %v, %d bytes: %d", h2, 1+i*300, res.StatusCode)
			}
		}
	}
}

// A body that does not come is answered 408, and one of any size arrives whole.
func TestBodiesArriveWhole(t *testing.T) {
	t.Parallel()
	e := start(t, options{})
	e.handler.SmallBodyTime = 300 * time.Millisecond
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		_, _ = fmt.Fprint(w, len(b), strings.Count(string(b), "x"), r.ContentLength, err)
	}))
	mustClaim(t, c, "/githost/public")
	for _, size := range []int{0, 1, 8<<10 - 1, 8 << 10, 8<<10 + 1, 100_000} {
		for _, known := range []bool{true, false} {
			var body io.Reader = strings.NewReader(strings.Repeat("x", size))
			if !known {
				body = io.MultiReader(body)
			}
			res, err := e.public.Post(e.publicURL+"/githost/public/x", "text/plain", body)
			if err != nil {
				t.Fatal(err)
			}
			out, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			length := size
			if !known && size >= 8<<10 { // it is not all here when the service gets it
				length = -1
			}
			if want := fmt.Sprint(size, size, length, nil); string(out) != want {
				t.Errorf("%d bytes, length known %v: %q, want %q", size, known, out, want)
			}
		}
	}
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() { _, _ = pw.Write([]byte("x")) }()
	res, err := e.public.Post(e.publicURL+"/githost/public/x", "text/plain", pr)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusRequestTimeout {
		t.Errorf("a body that does not come: %d", res.StatusCode)
	}
}
