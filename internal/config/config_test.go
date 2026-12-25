package config

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/keys"
	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

const table = `{"version":1,"hosts":[{"host":"nodes.public.example.test","project":"nodes","endpoints":[{"path":"/join","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":[]}]}]}`

func setAll(t *testing.T, anchors string) {
	for _, name := range []string{"QITS_HTTP_ADDR", "QITS_PUBLIC_ADDR", "QITS_TLS_CERT_FILE", "QITS_TLS_KEY_FILE", "QITS_TLS_RELOAD_INTERVAL", "QITS_PUBLIC_DRAIN_TIMEOUT",
		"QITS_PUBLIC_PORT", "QITS_PUBLIC_HOLD_WINDOW", "QITS_PUBLIC_HOLD_MAX", "QITS_PUBLIC_TASK_ID", "QITS_PUBLIC_STATUS_PRINCIPAL",
		"QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY", "QITS_PUBLIC_HANDSHAKE_FAILURE_BURST", "QITS_PUBLIC_HANDSHAKE_FAILURE_REFILL", "QITS_PUBLIC_SUMMARY_INTERVAL",
		"QITS_PUBLIC_MAX_REGISTERING", "QITS_PUBLIC_HANDSHAKE_TIMEOUT", "QITS_PUBLIC_SLOT_WAIT", "QITS_PUBLIC_CERT_TIMEOUT", "QITS_PUBLIC_MAX_PENDING",
		"QITS_PUBLIC_FIRST_CLAIM_TIMEOUT", "QITS_PUBLIC_MAX_SESSIONS", "QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL",
		"QITS_PUBLIC_MAX_HANDSHAKES", "QITS_PUBLIC_MAX_CONNECTIONS", "QITS_PUBLIC_MAX_REQUESTS", "QITS_PUBLIC_MAX_REQUESTS_PER_SESSION", "QITS_PUBLIC_MAX_REQUESTS_PER_PRINCIPAL",
		"QITS_PUBLIC_BODY_TIMEOUT", "QITS_PUBLIC_MAX_CONNECTIONS_PER_SOURCE", "QITS_PUBLIC_MAX_REQUESTS_PER_SOURCE",
		"QITS_PUBLIC_MAX_REQUEST_DURATION", "QITS_PUBLIC_MIN_TRANSFER_RATE",
		"QITS_PUBLIC_MAX_HANDSHAKES_PER_SOURCE", "QITS_PUBLIC_MAX_PENDING_PER_SOURCE"} {
		t.Setenv(name, "")
	}
	// Removed: set at all, even empty, it stops the start.
	t.Setenv("QITS_PUBLIC_CLIENT_ADDRESSES", "")
	_ = os.Unsetenv("QITS_PUBLIC_CLIENT_ADDRESSES")
	t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", table)
	t.Setenv("QITS_TRUST_ANCHORS", anchors)
}

func TestDefaults(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.PublicAddr != ":8443" || c.CertFile != DefaultCertFile || c.KeyFile != DefaultKeyFile ||
		c.CertInterval != time.Minute || c.DrainTimeout != 10*time.Second || c.PublicPort != "8443" ||
		c.HoldWindow != 30*time.Second || c.HoldMax != 10*time.Second || c.TaskID == "" ||
		c.MaxClientValidity != 24*time.Hour+10*time.Minute || c.FailureBurst != 20 || c.FailureRefill != 3*time.Second ||
		c.SummaryInterval != 5*time.Minute || c.MaxRegistering != 64 || c.HandshakeTimeout != 10*time.Second ||
		c.SlotWait != 5*time.Second || c.CertTimeout != 3*time.Second || c.MaxPending != 512 ||
		c.MaxHandshakes != 256 || c.MaxConnections != 256 || c.MaxRequests != 64 || c.MaxRequestsPerSession != 16 || c.MaxRequestsPerPrincipal != 32 ||
		c.BodyTimeout != 30*time.Second || c.MaxConnectionsPerSource != 32 || c.MaxRequestsPerSource != 8 ||
		c.MaxRequestDuration != 5*time.Minute || c.MinTransferRate != 1024 ||
		c.FirstClaimTimeout != 10*time.Second || c.MaxSessions != 128 || c.MaxSessionsPerPrincipal != 16 ||
		c.MaxHandshakesPerSource != 16 || c.MaxPendingPerSource != 64 ||
		c.StatusPrincipal != "application:qits-deployments-goservice" {
		t.Fatalf("defaults: %+v", c)
	}
	if !c.Table.Granted("nodes.public.example.test", "application:nodes-control", "/join") || c.Anchors == nil {
		t.Fatalf("the handed-over table and anchors: %+v", c)
	}
}

// Missing or broken configuration stops the start: a broken endpoint table,
// no anchors, an anchor that is no CA. public-ingress needs no idp client: none of
// QITS_RESOURCE_IDP_* is read.
func TestMissingConfigurationStopsTheStart(t *testing.T) {
	ca := testpki.NewCA(t, "anchors")
	leaf := ca.Application(t, "dev", "x")
	leafPEM := "-----BEGIN CERTIFICATE-----\n" + b64(leaf.Certificate[0]) + "-----END CERTIFICATE-----\n"
	for name, set := range map[string]func(){
		"broken endpoint table":              func() { t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", "{") },
		"another table version":              func() { t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", `{"version":2,"hosts":[]}`) },
		"qits-public's table":                func() { t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", `{"version":1,"claims":[]}`) },
		"a public port of 0":                 func() { t.Setenv("QITS_PUBLIC_PORT", "0") },
		"a public port with a zero in front": func() { t.Setenv("QITS_PUBLIC_PORT", "08443") },
		"a public port that is an address":   func() { t.Setenv("QITS_PUBLIC_PORT", ":8443") },
		"a public port too high":             func() { t.Setenv("QITS_PUBLIC_PORT", "65536") },
		"no anchors":                         func() { t.Setenv("QITS_TRUST_ANCHORS", "") },
		"a leaf as anchor":                   func() { t.Setenv("QITS_TRUST_ANCHORS", leafPEM) },
		"a zero burst":                       func() { t.Setenv("QITS_PUBLIC_HANDSHAKE_FAILURE_BURST", "0") },
		"a client certificate window over a workload certificate's": func() {
			t.Setenv("QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY", "24h11m")
		},
		"a seven-day client certificate window": func() { t.Setenv("QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY", "168h") },
		"a first claim wait over a minute":      func() { t.Setenv("QITS_PUBLIC_FIRST_CLAIM_TIMEOUT", "61s") },
		"no session cap":                        func() { t.Setenv("QITS_PUBLIC_MAX_SESSIONS", "0") },
		"a huge session cap":                    func() { t.Setenv("QITS_PUBLIC_MAX_SESSIONS", "1000000") },
		"a negative cap per principal":          func() { t.Setenv("QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL", "-1") },
		"a huge cap per principal":              func() { t.Setenv("QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL", "65") },
		"a principal cap over half the sessions": func() {
			t.Setenv("QITS_PUBLIC_MAX_SESSIONS", "20")
			t.Setenv("QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL", "11")
		},
		"no handshake cap":                      func() { t.Setenv("QITS_PUBLIC_MAX_HANDSHAKES", "0") },
		"a huge handshake cap":                  func() { t.Setenv("QITS_PUBLIC_MAX_HANDSHAKES", "100000") },
		"no connection cap":                     func() { t.Setenv("QITS_PUBLIC_MAX_CONNECTIONS", "-5") },
		"a huge connection cap":                 func() { t.Setenv("QITS_PUBLIC_MAX_CONNECTIONS", "100000") },
		"no request cap":                        func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS", "0") },
		"a huge request cap":                    func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS", "5000") },
		"no request cap per session":            func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS_PER_SESSION", "0") },
		"no request cap per principal":          func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS_PER_PRINCIPAL", "0") },
		"a principal cap as high as all":        func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS_PER_PRINCIPAL", "64") },
		"a session cap above the principal's":   func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS_PER_SESSION", "40") },
		"a session cap the clients cannot take": func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS_PER_SESSION", "17") },
		"no body timeout":                       func() { t.Setenv("QITS_PUBLIC_BODY_TIMEOUT", "0s") },
		"an hour's body timeout":                func() { t.Setenv("QITS_PUBLIC_BODY_TIMEOUT", "1h") },
		"a huge pending cap":                    func() { t.Setenv("QITS_PUBLIC_MAX_PENDING", "100000") },
		"no per-source connection cap":          func() { t.Setenv("QITS_PUBLIC_MAX_CONNECTIONS_PER_SOURCE", "0") },
		"a huge per-source connection cap":      func() { t.Setenv("QITS_PUBLIC_MAX_CONNECTIONS_PER_SOURCE", "5000") },
		"no per-source request cap":             func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS_PER_SOURCE", "-1") },
		"an address with over a quarter":        func() { t.Setenv("QITS_PUBLIC_MAX_REQUESTS_PER_SOURCE", "17") },
		"no per-source handshake cap":           func() { t.Setenv("QITS_PUBLIC_MAX_HANDSHAKES_PER_SOURCE", "0") },
		"a /48 holding over a quarter":          func() { t.Setenv("QITS_PUBLIC_MAX_HANDSHAKES_PER_SOURCE", "17") },
		"no per-source pending cap":             func() { t.Setenv("QITS_PUBLIC_MAX_PENDING_PER_SOURCE", "0") },
		"a /48 holding over half the pending":   func() { t.Setenv("QITS_PUBLIC_MAX_PENDING_PER_SOURCE", "65") },
		"no request duration":                   func() { t.Setenv("QITS_PUBLIC_MAX_REQUEST_DURATION", "0s") },
		"a day's request duration":              func() { t.Setenv("QITS_PUBLIC_MAX_REQUEST_DURATION", "24h") },
		"no transfer rate":                      func() { t.Setenv("QITS_PUBLIC_MIN_TRANSFER_RATE", "0") },
		"a transfer rate of one byte":           func() { t.Setenv("QITS_PUBLIC_MIN_TRANSFER_RATE", "1") },
		"a huge transfer rate":                  func() { t.Setenv("QITS_PUBLIC_MIN_TRANSFER_RATE", "100000000") },
		"a status principal of another kind":    func() { t.Setenv("QITS_PUBLIC_STATUS_PRINCIPAL", "user:somebody") },
		"a status principal with no kind":       func() { t.Setenv("QITS_PUBLIC_STATUS_PRINCIPAL", "qits-deployments") },
		"a minute's handshake":                  func() { t.Setenv("QITS_PUBLIC_HANDSHAKE_TIMEOUT", "2m") },
	} {
		setAll(t, string(ca.PEM))
		set()
		if _, err := Load(); err == nil {
			t.Errorf("%s: started", name)
		}
	}
}

func TestADurationMustBePositive(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	t.Setenv("QITS_TLS_RELOAD_INTERVAL", "-1s")
	if _, err := Load(); err == nil {
		t.Fatal("a negative interval was accepted")
	}
}

// The registration settings of the old overlay listener are gone
// (qits-3523, criterion 5).
func TestNoInternalRegistrationSettingRemains(t *testing.T) {
	raw, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"QITS_PUBLIC_REGISTER_ADDR", "QITS_PUBLIC_REGISTER_NETWORKS", "QITS_PUBLIC_CLAIMS_URL", "10.231.", "9443", "tasks."} {
		if strings.Contains(string(raw), gone) {
			t.Errorf("config.go still reads %q", gone)
		}
	}
}

func b64(der []byte) string {
	s := base64.StdEncoding.EncodeToString(der)
	var b strings.Builder
	for len(s) > 64 {
		b.WriteString(s[:64] + "\n")
		s = s[64:]
	}
	b.WriteString(s + "\n")
	return b.String()
}

// The defaults' worst case fits the 352 MiB the deployment declares, under
// the soft limit; it would not fit the 128 MiB of before. Limits whose worst
// case is over the container's memory stop the start.
func TestTheDefaultLimitsFitTheDeclaredMemory(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Fits(352 << 20); err != nil {
		t.Fatal(err)
	}
	// The second review's bounds (session control window, streams a
	// service leaves open, response headers) do not fit 256 MiB.
	if err := c.Fits(256 << 20); err == nil {
		t.Fatalf("the defaults (%d MiB) fit 256 MiB; the budget misses a bound", c.Budget()>>20)
	}
	raw, err := os.ReadFile("../../.config/qits/deployments.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\nmemory: 352m\n") {
		t.Fatal("deployments.yml does not declare memory: 352m")
	}
	t.Setenv("QITS_PUBLIC_MAX_CONNECTIONS", "1024")
	t.Setenv("QITS_PUBLIC_MAX_HANDSHAKES", "1024")
	if c, err = Load(); err != nil {
		t.Fatal(err)
	}
	if err := c.Fits(352 << 20); err == nil {
		t.Fatalf("a worst case of %d MiB fits 352 MiB", c.Budget()>>20)
	}
}

// There is no mode without client addresses: the removed setting stops
// the start, whatever its value, so no deployment keeps it by mistake.
func TestTheRemovedClientAddressSettingStopsTheStart(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	for _, v := range []string{"shared-ingress", "own", ""} {
		t.Setenv("QITS_PUBLIC_CLIENT_ADDRESSES", v)
		if _, err := Load(); err == nil {
			t.Fatalf("QITS_PUBLIC_CLIENT_ADDRESSES=%q started", v)
		}
	}
}

// Without a table the ingress starts (qits-5263): the certificates state
// what is served. Unset and empty are both no table.
func TestNoTableStarts(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	for _, v := range []string{"", "  \n"} {
		t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", v)
		c, err := Load()
		if err != nil || c.Table != nil {
			t.Fatalf("%q: %v %v", v, c.Table, err)
		}
		if err := c.Fits(352 << 20); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Unsetenv("QITS_PUBLIC_ENDPOINT_TABLE")
	if c, err := Load(); err != nil || c.Table != nil {
		t.Fatalf("unset: %v %v", c.Table, err)
	}
}

// An empty table is valid: the ingress starts and serves no host.
func TestAnEmptyTableStarts(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", `{"version":1,"hosts":[]}`)
	c, err := Load()
	if err != nil || len(c.Table.Names()) != 0 {
		t.Fatalf("%v %v", c.Table, err)
	}
}

// An access other than open or key stops the start. The issuers the table
// names add nothing to the worst case: it counts keys.MaxIssuers of them,
// wherever they are named.
func TestAnUnknownAccessStopsTheStartAndIssuersCount(t *testing.T) {
	setAll(t, string(testpki.NewCA(t, "anchors").PEM))
	ep := func(access string) string {
		return `{"version":1,"hosts":[{"host":"nodes.public.example.org","project":"nodes","endpoints":[` +
			`{"path":"/join","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":[]},` +
			`{"path":"/join/sh","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":[],"access":"` + access + `"}` +
			`],"issuers":["application:nodes-control"]}]}`
	}
	t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", ep("closed"))
	if _, err := Load(); err == nil {
		t.Fatal("a table with access closed started")
	}
	t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", `{"version":1,"hosts":[]}`)
	plain, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", ep("key"))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Table.Access("nodes.public.example.org", "/join/sh/x") != "key" {
		t.Fatal("access key not read")
	}
	if d := c.Budget() - plain.Budget(); d != 0 {
		t.Fatalf("an issuer of the table adds %d bytes to the worst case", d)
	}
	t.Setenv("QITS_PUBLIC_ENDPOINT_TABLE", "")
	none, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if none.Budget() != plain.Budget() || plain.Budget() < keys.MaxIssuers*keys.CostPerIssuer {
		t.Fatalf("the worst case without a table %d, with one %d", none.Budget(), plain.Budget())
	}
}
