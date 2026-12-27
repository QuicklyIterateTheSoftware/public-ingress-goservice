package stats

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
	"time"
)

// One summary line carries requests per prefix, 404s, 503s and the
// registration handshake counts, and the next interval starts at zero.
func TestTheSummaryLineCarriesTheCountsAndResets(t *testing.T) {
	var s Stats
	s.Served("/a")
	s.Served("/a")
	s.Served("/b")
	s.NotFound()
	s.Unavailable()
	s.Unavailable()
	s.BadRequest()
	s.Alias("host/a")
	s.Alias("host/a")
	s.Alias("")
	s.HandshakeFailed()
	s.HandshakeBusy()
	s.HandshakeLogSuppressed()
	var buf bytes.Buffer
	s.Log(slog.New(slog.NewJSONHandler(&buf, nil)), 5*time.Minute)
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	served := line["served"].(map[string]any)
	if line["event"] != "summary" || served["/a"] != 2.0 || served["/b"] != 1.0 || line["notFound"] != 1.0 ||
		line["unavailable"] != 2.0 || line["badRequest"] != 1.0 || line["registrationHandshakesFailed"] != 1.0 ||
		line["registrationHandshakesBusy"] != 1.0 || line["registrationHandshakeLogsSuppressed"] != 1.0 || line["interval"] != "5m0s" {
		t.Fatalf("%s", buf.String())
	}
	alias := line["alias"].(map[string]any)
	if line["aliasRequests"] != 3.0 || len(alias) != 2 || alias["host/a"] != 2.0 || alias["unmatched"] != 1.0 {
		t.Fatalf("the requests on an alias: %s", buf.String())
	}
	if next := s.Take(); len(next.Served) != 0 || len(next.Alias) != 0 || next.NotFound != 0 || next.Unavailable != 0 {
		t.Fatalf("not reset: %+v", next)
	}
	// The totals go on over the summaries.
	s.Served("/a")
	if total := s.Total("/a"); total.Requests != 3 || time.Since(total.Last) > time.Minute {
		t.Fatalf("the total after a summary: %+v", total)
	}
	if total := s.Total("/c"); total != (Total{}) {
		t.Fatalf("the total of a prefix never served: %+v", total)
	}
	var none *Stats
	none.Served("/a") // a nil Stats counts nothing and does not panic
	if none.Total("/a") != (Total{}) {
		t.Fatal("a nil Stats has a total")
	}
}
