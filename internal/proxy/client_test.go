package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTheNameOfAClient(t *testing.T) {
	h := &Handler{}
	day := time.Date(2026, 12, 24, 23, 59, 0, 0, time.UTC)
	name := func(remote string) string { return clientName(h.sources(remote), "a.public.example", day) }
	one := name("192.0.2.1:1")
	if len(one) != 22 || one != name("192.0.2.1:2") || one != name("[::ffff:192.0.2.1]:3") {
		t.Errorf("one address: %q", one)
	}
	if name("[2001:db8:1:100::1]:1") != name("[2001:db8:1:1ff::2]:1") {
		t.Error("two names in one /56")
	}
	sources := h.sources("192.0.2.1:1")
	for what, other := range map[string]string{
		"another address":  name("192.0.2.2:1"),
		"another /56":      name("[2001:db8:1:200::1]:1"),
		"another host":     clientName(sources, "b.public.example", day),
		"the next day":     clientName(sources, "a.public.example", day.Add(time.Minute)),
		"the same /56 yet": name("[2001:db8:1:100::1]:1"),
	} {
		if other == one || other == "" {
			t.Errorf("%s: %q", what, other)
		}
	}
	h.SharedSources = true
	if got := name("192.0.2.1:1"); got != "" {
		t.Errorf("clients that cannot be told apart have the name %q", got)
	}
}

// The service gets the ingress's name for the client, never the client's own.
func TestAClientDoesNotNameItself(t *testing.T) {
	srv := answerProxy(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Join(r.Header.Values(ClientHeader), ","))
	})
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/b/x", nil)
	req.Header[ClientHeader] = []string{"mine", "another"}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if want := clientName([]string{"127.0.0.1"}, testHost, time.Now()); string(body) != want {
		t.Errorf("got %q, want %q", body, want)
	}
}
