package story_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
)

// nodesControlJoin is a copy of internal/server/testdata/public-join.json in nodes-control-goservice, whose
// TestTheRecordedPublicJoin holds it to what that service answers. Do not edit it here.
//
//go:embed testdata/nodes-control-join.json
var nodesControlJoin []byte

// A machine joins the nodes' network through this ingress, and takes the answer only with its signature. So the body
// and the header must arrive as nodes-control sent them.
func TestAnAnswerOfNodesControlArrivesWithItsSignature(t *testing.T) {
	var recorded struct {
		Request, Answer, Key string
		Status               int
		Headers              map[string]string
	}
	if err := json.Unmarshal(nodesControlJoin, &recorded); err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.DecodeString(recorded.Key)
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatalf("the key %q", recorded.Key)
	}
	e := start(t, options{claims: []claims.Endpoint{{Principal: githost, Path: "/join"}}})
	c := e.dial(t, "qits-githost-goservice")
	if reply, err := c.Claim("/join"); err != nil || reply.Op != "claimed" {
		t.Fatalf("%+v, %v", reply, err)
	}
	got := make(chan string, 2)
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- string(body)
		for name, value := range recorded.Headers {
			w.Header().Set(name, value)
		}
		w.WriteHeader(recorded.Status)
		_, _ = io.WriteString(w, recorded.Answer)
	}))
	for _, h2 := range []bool{false, true} {
		tr := toListener(e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost})
		tr.ForceAttemptHTTP2 = h2
		res, err := (&http.Client{Transport: tr}).Post(e.publicURL+"/join", "application/json", strings.NewReader(recorded.Request))
		if err != nil {
			t.Fatal(err)
		}
		answer, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil || res.StatusCode != recorded.Status || string(answer) != recorded.Answer || (res.ProtoMajor == 2) != h2 {
			t.Errorf("%s: %d %s, %v", res.Proto, res.StatusCode, answer, err)
		}
		if body := <-got; body != recorded.Request {
			t.Errorf("%s: the service got %s", res.Proto, body)
		}
		asked, said := sha256.Sum256([]byte(recorded.Request)), sha256.Sum256(answer)
		signature, _ := base64.RawURLEncoding.DecodeString(res.Header.Get("Answer-Signature"))
		if !ed25519.Verify(key, slices.Concat([]byte("nodes join\n"), asked[:], said[:]), signature) {
			t.Errorf("%s: the machine refuses the answer, its signature is %q", res.Proto, res.Header.Get("Answer-Signature"))
		}
	}
}
