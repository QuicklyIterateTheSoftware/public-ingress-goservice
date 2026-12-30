// Command public-ingress is the platform's public ingress: it serves one host
// per project, <project>.public.<domain>, on the ports 8443 and 443: every one that its
// own certificate's *.public.<domain> covers. It serves only the paths that a
// service may publish, and each only while that service is registered: the
// service dials its own project's host through the internet, like any
// outside client, registers with ALPN public-ingress/1 and its workload
// certificate, and each public request goes down the session it opened. The
// certificate states what it may publish (qits-5263). Every other path
// answers 401 without a valid key and 404 with one; a host not served is
// refused in the handshake.
//
// public-ingress is on no network a private service is on, and it opens no
// connection of its own (qits-3523): its certificate and the trust anchors
// come from the deployer at deploy time (or from /var/lib/public-ingress in
// standalone systemd mode), what each service may publish from the certificate
// the service shows, and its logs go to standard output.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/certsource"
	"qits.wohlben.eu/public-ingress-goservice/internal/config"
	"qits.wohlben.eu/public-ingress-goservice/internal/egress"
	"qits.wohlben.eu/public-ingress-goservice/internal/fair"
	"qits.wohlben.eu/public-ingress-goservice/internal/grants"
	"qits.wohlben.eu/public-ingress-goservice/internal/hosts"
	"qits.wohlben.eu/public-ingress-goservice/internal/install"
	"qits.wohlben.eu/public-ingress-goservice/internal/keys"
	"qits.wohlben.eu/public-ingress-goservice/internal/memlimit"
	"qits.wohlben.eu/public-ingress-goservice/internal/mgmt"
	"qits.wohlben.eu/public-ingress-goservice/internal/proxy"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
	"qits.wohlben.eu/public-ingress-goservice/internal/server"
	"qits.wohlben.eu/public-ingress-goservice/internal/stats"
	"qits.wohlben.eu/public-ingress-goservice/internal/updater"
	"qits.wohlben.eu/qits-integrations-golib/health"
)

// version is stamped at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", Publisher)
	slog.SetDefault(log)

	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "lock-egress":
			if err := runLockEgress(args[1:], log, egress.InstallForUID); err != nil {
				log.Error("lock-egress failed", "error", err)
				os.Exit(1)
			}
			return
		case "apply-update":
			if err := runApplyUpdate(args[1:], log); err != nil {
				log.Error("apply-update failed", "error", err)
				os.Exit(1)
			}
			return
		case "install":
			if err := runInstall(args[1:], log, os.Stdout); err != nil {
				log.Error("install failed", "error", err)
				os.Exit(1)
			}
			return
		}
	}

	opts, showVersion, err := parseServeFlags(args)
	if err != nil {
		log.Error("invalid arguments", "error", err)
		os.Exit(2)
	}
	if showVersion {
		fmt.Println(version)
		return
	}

	// Standalone mode relies on systemd ExecStartPre=+ lock-egress and starts
	// directly as an unprivileged user with zero capabilities. Container mode
	// runs the two-stage NET_ADMIN self-lock below.
	if !opts.Standalone && !isStandaloneEnv() {
		if st, err := egress.Self(); err != nil || os.Geteuid() == 0 || st.HasNetAdmin() {
			// The first stage: lock the egress, give up every capability, start
			// again. It returns only on failure.
			if err == nil {
				err = lockEgress(log)
			}
			log.Error("public-ingress refuses to start: it could not lock its outbound connections", "error", err)
			os.Exit(1)
		}
	}
	if err := run(log, opts); err != nil {
		log.Error("public-ingress stopped", "error", err)
		os.Exit(1)
	}
}

func isStandaloneEnv() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("QITS_PUBLIC_STANDALONE")))
	return v == "true" || v == "1"
}

func parseServeFlags(args []string) (opts config.Options, showVersion bool, err error) {
	fs := flag.NewFlagSet("public-ingress", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&opts.Standalone, "standalone", false, "run in standalone systemd mode")
	fs.StringVar(&opts.StateDir, "state-dir", "", "persistent state directory in standalone mode")
	fs.StringVar(&opts.ConfigDir, "config-dir", "", "root-owned config directory in standalone mode")
	fs.StringVar(&opts.HealthSock, "health-sock", "", "local Unix domain socket path for /q/health/live in standalone mode")
	var vLong, vShort bool
	fs.BoolVar(&vLong, "version", false, "print version and exit")
	fs.BoolVar(&vShort, "V", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return opts, false, err
	}
	if fs.NArg() > 0 {
		return opts, false, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return opts, vLong || vShort, nil
}

func runApplyUpdate(args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("apply-update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfg updater.Config
	fs.StringVar(&cfg.UpdatesDir, "updates-dir", updater.DefaultUpdatesDir, "staged updates directory")
	fs.StringVar(&cfg.SigningKeyFile, "signing-key-file", updater.DefaultSigningKeyFile, "release signing public key file")
	fs.StringVar(&cfg.TargetBinary, "target", updater.DefaultTargetBinary, "installed binary path")
	fs.StringVar(&cfg.StagingDir, "staging-dir", "", "root-owned 0700 staging dir on target filesystem")
	fs.StringVar(&cfg.ServiceName, "service", updater.DefaultServiceName, "systemd service name")
	fs.StringVar(&cfg.HealthSock, "health-sock", updater.DefaultHealthSock, "local Unix domain socket for /q/health/live")
	fs.DurationVar(&cfg.HealthTimeout, "health-timeout", updater.DefaultHealthTimeout, "liveness wait timeout after restart")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	cfg.Log = log
	return updater.Apply(context.Background(), cfg)
}

func runInstall(args []string, log *slog.Logger, out io.Writer) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		cfg            install.Config
		mgmtCAFile     string
		mgmtCAPEM      string
		signingKey     string
		signingKeyFile string
		sigFile        string
	)
	fs.StringVar(&mgmtCAFile, "mgmt-ca", "", "path to management client CA PEM")
	fs.StringVar(&mgmtCAPEM, "mgmt-ca-pem", "", "management client CA PEM content")
	fs.StringVar(&cfg.MgmtCASHA256, "ca-sha256", "", "expected SHA-256 of management client CA PEM")
	fs.StringVar(&signingKey, "signing-key", "", "Ed25519 release-signing public key")
	fs.StringVar(&signingKeyFile, "signing-key-file", "", "path to Ed25519 release-signing public key(s)")
	fs.StringVar(&sigFile, "sig", "", "path to base64 Ed25519 signature of this binary")
	fs.StringVar(&cfg.Version, "version", "", "expected release version when --sig is provided")
	fs.StringVar(&cfg.StateDir, "state-dir", config.DefaultStateDir, "persistent state directory")
	fs.StringVar(&cfg.ConfigDir, "config-dir", config.DefaultConfigDir, "root-owned configuration directory")
	fs.StringVar(&cfg.TargetBinary, "target", install.DefaultTargetBinary, "installed binary path")
	fs.StringVar(&cfg.SystemdDir, "systemd-dir", install.DefaultSystemdDir, "systemd unit directory")
	fs.StringVar(&cfg.User, "user", install.DefaultUser, "unprivileged service user")
	fs.DurationVar(&cfg.EnrollTTL, "enroll-ttl", mgmt.DefaultEnrollTTL, "enrollment secret lifetime")
	fs.BoolVar(&cfg.NoSystemd, "no-systemd", false, "skip systemctl daemon-reload and enable --now")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	if mgmtCAFile != "" && mgmtCAPEM != "" {
		return errors.New("specify only one of --mgmt-ca or --mgmt-ca-pem")
	}
	if mgmtCAFile != "" {
		raw, err := os.ReadFile(mgmtCAFile)
		if err != nil {
			return fmt.Errorf("read --mgmt-ca: %w", err)
		}
		cfg.MgmtCAPEM = raw
	} else if mgmtCAPEM != "" {
		cfg.MgmtCAPEM = []byte(mgmtCAPEM)
	}

	if signingKey != "" && signingKeyFile != "" {
		return errors.New("specify only one of --signing-key or --signing-key-file")
	}
	if signingKeyFile != "" {
		raw, err := os.ReadFile(signingKeyFile)
		if err != nil {
			return fmt.Errorf("read --signing-key-file: %w", err)
		}
		cfg.SigningKeysRaw = raw
	} else if signingKey != "" {
		cfg.SigningKeysRaw = []byte(signingKey + "\n")
	}

	if sigFile != "" {
		raw, err := os.ReadFile(sigFile)
		if err != nil {
			return fmt.Errorf("read --sig: %w", err)
		}
		cfg.SignatureB64 = strings.TrimSpace(string(raw))
	}

	// Enrollment token is read exclusively from the environment, never CLI flags.
	cfg.EnrollToken = os.Getenv("QITS_PUBLIC_ENDPOINT_TOKEN")
	cfg.Log = log

	res, err := install.Run(cfg)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, res.CertFingerprint)
	return nil
}

func runLockEgress(args []string, log *slog.Logger, install func(uint32) error) error {
	fs := flag.NewFlagSet("lock-egress", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var userName, uidStr string
	fs.StringVar(&userName, "user", "", "username whose outbound traffic to lock")
	fs.StringVar(&uidStr, "uid", "", "numeric UID whose outbound traffic to lock")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	uid, err := resolveLockEgressUID(userName, uidStr)
	if err != nil {
		return err
	}
	if err := install(uid); err != nil {
		return err
	}
	log.Info("installed per-UID egress rules", "event", "egress-rules", "uid", uid, "table", "inet "+egress.Table)
	return nil
}

func resolveLockEgressUID(userName, uidStr string) (uint32, error) {
	userName = strings.TrimSpace(userName)
	uidStr = strings.TrimSpace(uidStr)
	if (userName == "") == (uidStr == "") {
		return 0, errors.New("lock-egress requires exactly one of --user or --uid")
	}
	var uid64 uint64
	var err error
	if userName != "" {
		u, err := user.Lookup(userName)
		if err != nil {
			return 0, fmt.Errorf("look up user %q: %w", userName, err)
		}
		uid64, err = strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("parse UID %q for user %q: %w", u.Uid, userName, err)
		}
	} else {
		uid64, err = strconv.ParseUint(uidStr, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid --uid %q: %w", uidStr, err)
		}
	}
	if uid64 == 0 {
		return 0, egress.ErrRootUID
	}
	return uint32(uid64), nil
}

type runtimeSources struct {
	certs          *certsource.FileSource
	mgmtCerts      *certsource.FileSource
	anchorFiles    *certsource.AnchorFileSource
	anchorPool     func() *x509.CertPool
	mgmtAnchors    *certsource.AnchorFileSource
	mgmtAnchorPool func() *x509.CertPool
}

// loadRuntimeSources initializes certificate and trust anchor sources.
// In standalone mode:
//   - mgmt-host.{crt,key} is required at startup (fails fast if missing/corrupt).
//   - tls.{crt,key} and trust-anchors.pem are optional on day 0 (warn and
//     continue; live-reloaded once written).
//
// In container mode:
//   - tls.{crt,key} is optional at startup (warn and continue).
//   - static cfg.Anchors is used.
func loadRuntimeSources(ctx context.Context, cfg config.Config, log *slog.Logger) (*runtimeSources, error) {
	certs := certsource.NewFileSource(cfg.CertFile, cfg.KeyFile)
	certs.Interval, certs.Log = cfg.CertInterval, log
	if _, err := certs.Load(); err != nil {
		// Not fatal: the files may appear later. Readiness says so.
		log.Warn("no public certificate yet", "error", err)
	}
	go certs.Run(ctx.Done())

	rs := &runtimeSources{certs: certs}
	if !cfg.Standalone {
		return rs, nil
	}

	mgmt := certsource.NewFileSource(cfg.MgmtCertFile, cfg.MgmtKeyFile)
	mgmt.Interval, mgmt.Log = cfg.CertInterval, log
	if _, err := mgmt.Load(); err != nil {
		return nil, fmt.Errorf("standalone mode requires management host keypair (%s, %s): %w",
			cfg.MgmtCertFile, cfg.MgmtKeyFile, err)
	}
	go mgmt.Run(ctx.Done())
	rs.mgmtCerts = mgmt

	if cfg.Anchors == nil {
		anchors := certsource.NewAnchorFileSource(cfg.AnchorsFile)
		anchors.Interval, anchors.Log = cfg.CertInterval, log
		if _, err := anchors.Load(); err != nil {
			log.Warn("no trust anchors yet; workload verification fails closed until trust-anchors.pem appears",
				"file", cfg.AnchorsFile, "error", err)
		}
		go anchors.Run(ctx.Done())
		rs.anchorFiles = anchors
		rs.anchorPool = anchors.Pool
	}
	if cfg.MgmtClientCAFile != "" {
		mgmtCA := certsource.NewAnchorFileSource(cfg.MgmtClientCAFile)
		mgmtCA.Interval, mgmtCA.Log = cfg.CertInterval, log
		if _, err := mgmtCA.Load(); err != nil {
			log.Warn("no management client CA yet; public-ingress-mgmt/1 fails closed until mgmt-client-ca.pem appears",
				"file", cfg.MgmtClientCAFile, "error", err)
		}
		go mgmtCA.Run(ctx.Done())
		rs.mgmtAnchors = mgmtCA
		rs.mgmtAnchorPool = mgmtCA.Pool
	}
	return rs, nil
}

func run(log *slog.Logger, opts config.Options) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The second stage (and standalone runtime): no privilege left, and the
	// lock holds, or no start.
	if err := egress.SelfUnprivileged(); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	egressWatch := &egress.Watch{Probe: egress.ProbeNet, Interval: time.Minute, Log: log,
		Targets: func() []egress.Target { return egress.Targets(egress.DefaultGateway()) }}
	if err := egressWatch.Once(ctx); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	log.Info("outbound connections are blocked and the process holds no privilege", "event", "egress-locked")
	go egressWatch.Run(ctx)

	cfg, err := config.LoadWithOptions(opts)
	if err != nil {
		return err
	}
	// The Go heap's soft limit follows the container's memory, and the
	// limits' worst case must fit under it.
	switch limit, err := memlimit.Read(memlimit.Files); {
	case errors.Is(err, memlimit.ErrNone):
		log.Warn("no container memory limit found; the Go heap has no soft limit")
	case err != nil:
		return err
	default:
		if err := cfg.Fits(limit); err != nil {
			return err
		}
		soft := memlimit.Apply(limit, config.MemoryLimitShare)
		log.Info("the Go heap's soft limit follows the container", "containerBytes", limit, "softLimitBytes", soft,
			"worstCaseBytes", cfg.Budget())
	}

	sources, err := loadRuntimeSources(ctx, cfg, log)
	if err != nil {
		return err
	}
	certs := sources.certs

	started, counts := time.Now(), &stats.Stats{}
	registry := routing.NewRegistry()
	// The hosts served: one label below the current certificate's
	// *.public.<domain> (it reloads), and the aliases it names, at which no
	// service registers (served.Host knows none). The hosts that share the limits: those
	// with a session now (package grants keeps the set).
	served := &hosts.Served{Leaf: certs.Leaf}
	shared := fair.NewHosts()
	// The issuers' public keys and ended key ids, per host, sent over their
	// sessions and read by the proxy's key check (public-138).
	issued := &keys.Store{}
	// What the certificates of the services state, and what is remembered
	// of them (qits-5263).
	book := &grants.Book{Hosts: shared, Keys: issued}
	reg := &register.Server{Registry: registry, Served: served.Host, Hosts: shared, Grants: book,
		TaskID: cfg.TaskID, Log: log, Keys: issued,
		FirstClaimTimeout: cfg.FirstClaimTimeout, MaxSessions: cfg.MaxSessions,
		MaxSessionsPerPrincipal: cfg.MaxSessionsPerPrincipal,
		MaxStreams:              2 * cfg.MaxRequests, MaxStreamsPerSession: 2 * cfg.MaxRequestsPerSession,
		MaxStreamsPerPrincipal: 2 * cfg.MaxRequestsPerPrincipal,
		StatusPrincipal:        cfg.StatusPrincipal, Stats: counts, Started: started}
	log.Info("the services' certificates state what they may publish", "domains", hosts.Domains(certs.Leaf()))

	go counts.Run(ctx, log, cfg.SummaryInterval)

	var probes health.Registry
	probes.AddReadiness("public certificate", func(context.Context) error { return certs.Ready() })
	if sources.anchorFiles != nil {
		probes.AddReadiness("trust anchors", func(context.Context) error { return sources.anchorFiles.Ready() })
	}
	probes.AddReadiness("egress lock", egressWatch.Ready)

	handler := &proxy.Handler{
		CookieKeys:  proxy.KeysFromCertificate(certs),
		Registry:    registry,
		Keys:        issued,
		Grants:      book,
		Hosts:       shared,
		PublicPorts: []string{cfg.PublicPort, cfg.SecondPort},
		Started:     started,
		HoldWindow:  cfg.HoldWindow,
		HoldMax:     cfg.HoldMax,
		MaxHeld:     cfg.MaxRequests,
		Log:         log,
		Stats:       counts,

		Limits: proxy.Limits{
			MaxStreams:             cfg.MaxRequests,
			MaxStreamsPerSession:   cfg.MaxRequestsPerSession,
			MaxStreamsPerPrincipal: cfg.MaxRequestsPerPrincipal,
			MaxStreamsPerSource:    cfg.MaxRequestsPerSource,
			MaxDuration:            cfg.MaxRequestDuration,
			BodyTimeout:            cfg.BodyTimeout,
			MinRate:                cfg.MinTransferRate,
		},
	}
	plain := &http.Server{Addr: cfg.Addr, Handler: server.Plain(&probes), ReadHeaderTimeout: 10 * time.Second}
	var unixHealth *http.Server
	var unixHealthLn net.Listener
	if cfg.Standalone && cfg.HealthSockFile != "" {
		unixHealthLn, err = server.ListenUnixHealth(cfg.HealthSockFile)
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(cfg.HealthSockFile) }()
		unixHealth = &http.Server{Handler: server.Plain(&probes), ReadHeaderTimeout: 10 * time.Second}
	}

	// Two listeners, one for each public port. Everything behind them is
	// shared: the handler, the front and so every limit.
	public := server.Public(cfg.PublicAddr, server.OnlyHosts(served.Resolve, cfg.PublicPort, counts, handler), certs)
	second := server.Public(cfg.SecondAddr, server.OnlyHosts(served.Resolve, cfg.SecondPort, counts, handler), certs)
	front := &server.Front{
		Hosts: served.Resolve, HostSet: shared, Certs: certs, Anchors: cfg.Anchors, AnchorPool: sources.anchorPool,
		RegisterALPN: register.ALPN, Register: reg.ServeConn,
		MaxClientValidity:      cfg.MaxClientValidity,
		LogLimiter:             &server.Limiter{Burst: cfg.FailureBurst, Refill: cfg.FailureRefill},
		MaxRegistering:         cfg.MaxRegistering,
		SlotWait:               cfg.SlotWait,
		CertTimeout:            cfg.CertTimeout,
		MaxPending:             cfg.MaxPending,
		HandshakeTimeout:       cfg.HandshakeTimeout,
		MaxHandshakes:          cfg.MaxHandshakes,
		MaxConns:               cfg.MaxConnections,
		MaxConnsPerSource:      cfg.MaxConnectionsPerSource,
		MaxHandshakesPerSource: cfg.MaxHandshakesPerSource,
		MaxPendingPerSource:    cfg.MaxPendingPerSource,
		Stats:                  counts, Log: log,
	}
	if cfg.Standalone {
		mgmtSrv := &mgmt.Server{
			Version:               version,
			BinarySHA256:          mgmt.FileSHA256("/proc/self/exe"),
			Started:               started,
			Certs:                 sources.certs,
			MgmtCerts:             sources.mgmtCerts,
			Anchors:               sources.anchorFiles,
			EnrollSecretFile:      cfg.EnrollSecretFile,
			UpdatesDir:            cfg.UpdatesDir,
			ReleaseSigningKeyFile: cfg.ReleaseSigningKeyFile,
			EgressLocked:          func() bool { return egressWatch.Ready(context.Background()) == nil },
			Status:                reg.StatusSnapshot,
			Log:                   log,
		}
		front.MgmtALPN = mgmt.ALPN
		front.Mgmt = mgmtSrv.ServeConn
		front.MgmtCerts = sources.mgmtCerts
		front.MgmtAnchorPool = sources.mgmtAnchorPool
		front.MgmtPrincipal = cfg.StatusPrincipal
		front.MaxMgmtConns = server.DefaultMaxMgmtConns
	}

	lns, err := openPublicListeners(cfg)
	if err != nil {
		if unixHealthLn != nil {
			_ = unixHealthLn.Close()
		}
		return err
	}

	errs := make(chan error, 4)
	go func() { errs <- plain.ListenAndServe() }()
	if unixHealth != nil {
		go func() { errs <- unixHealth.Serve(unixHealthLn) }()
	}
	if cfg.Standalone {
		go func() { errs <- front.ServeWithMgmt(lns[0], public) }()
	} else {
		go func() { errs <- front.Serve(lns[0], public) }()
	}
	go func() { errs <- front.Serve(lns[1], second) }()
	log.Info("public-ingress listening", "standalone", cfg.Standalone, "plain", cfg.Addr,
		"healthSock", cfg.HealthSockFile,
		"public", lns[0].Addr().String(), "publicPort", cfg.PublicPort,
		"second", lns[1].Addr().String(), "secondPort", cfg.SecondPort, "task", cfg.TaskID)
	select {
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}

	// Tell the claiming services to dial again (they reach the task that
	// replaces this one), stop taking connections, let the running public
	// requests finish down the sessions still open, then end the sessions.
	reg.Drain()
	front.Close()
	drain, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
	defer cancel()
	err = server.Shutdown(drain, public, second)
	reg.Close()
	_ = plain.Shutdown(context.Background())
	if unixHealth != nil {
		_ = unixHealth.Shutdown(context.Background())
	}
	counts.Log(log, cfg.SummaryInterval)
	return err
}

func openPublicListeners(cfg config.Config) ([]net.Listener, error) {
	if cfg.Standalone {
		lns, adopted, err := server.SystemdListeners(cfg.PublicPort, cfg.SecondPort)
		if err != nil {
			return nil, err
		}
		if adopted {
			return lns, nil
		}
	}
	return server.Listen(cfg.PublicAddr, cfg.SecondAddr)
}

// lockEgress is the first stage, as root with CAP_NET_ADMIN: install the
// rules that drop every new outbound connection, check that they block,
// then give up root and every capability for good and execute this program
// again (package egress). Only in a container's own namespaces, as its
// first process or as the child of its init (swarm's Init: true runs
// docker-init first): anywhere else the rules would land in the host's
// network namespace (egress.InContainer).
func lockEgress(log *slog.Logger) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("started as root; the image runs as %d:%d and gains NET_ADMIN from the binary's file capability", egress.UID, egress.GID)
	}
	if err := egress.InContainer(); err != nil {
		return fmt.Errorf("started with NET_ADMIN outside a container's own namespaces; the egress lock is only installed in a container: %w", err)
	}
	if err := egress.Install(); err != nil {
		if errors.Is(err, syscall.EPERM) {
			return fmt.Errorf("%w: %w", egress.ErrNotPermitted, err)
		}
		return err
	}
	if err := egress.Check(context.Background(), egress.ProbeNet, egress.Targets(egress.DefaultGateway())); err != nil {
		return err
	}
	log.Info("installed the egress rules; giving up every capability", "event", "egress-rules",
		"table", "inet "+egress.Table)
	return egress.DropAndExec()
}

// Publisher names this service in its logs and telemetry.
const Publisher = "public-ingress"
