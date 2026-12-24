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
	for a := range 4 {
		client := fromClient(e, fmt.Sprintf("127.0.0.%d", 10+a))
		for k := range 24 {
			method, path := http.MethodPost, "/join"
			if k%2 == 0 {
				method, path = http.MethodPut, "/nodes/api/agent/report"
			}
			go func() {
				for t.Context().Err() == nil {
					ctx, stop := context.WithTimeout(t.Context(), 9*time.Second)
					pr, pw := io.Pipe()
					go func() { _, _ = pw.Write([]byte("{")); <-ctx.Done(); _ = pw.CloseWithError(ctx.Err()) }()
					r, _ := http.NewRequestWithContext(ctx, method, e.publicURL+path, pr)
					if res, err := client.Do(r); err == nil {
						_ = res.Body.Close()
					}
					stop()
				}
			}()
		}
	}
	time.Sleep(2 * time.Second)
	got := map[int]int{}
	for i := range 20 {
		time.Sleep(500 * time.Millisecond)
		got[e.getFrom(fmt.Sprintf("127.0.0.%d", 100+i), "/nodes/api/agent/peers")]++
	}
	if got[http.StatusNoContent] != 20 {
		t.Errorf("the others got %v", got)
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
			if !known && size >= 8<<10 {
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
