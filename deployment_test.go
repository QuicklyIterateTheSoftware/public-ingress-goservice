package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qits.wohlben.eu/public-ingress-goservice/internal/config"
	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

// declaration reads the top-level keys of .config/qits/deployments.yml.
func declaration(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(".config", "qits", "deployments.yml"))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || line[0] == '#' || line[0] == ' ' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("not a key: %q", line)
		}
		keys[k] = strings.TrimSpace(v)
	}
	return keys
}

// Criterion 1 of qits-3523 & public-155/qits-6061: public-ingress runs on a
// standalone public-endpoint machine with no Swarm container or overlay
// network. deployments.yml declares only application, public_ingress, and a
// standalone-era rollback_floor, with no Swarm-only keys and no platform
// routes, resources, or storage.
func TestTheDeploymentSharesNoNetworkWithAPrivateService(t *testing.T) {
	d := declaration(t)
	want := map[string]string{
		"application": "public-ingress",
		// The deployer hands the certificate for *.public.<domain> only to this
		// application of this repository, and only with this key (qits-5006).
		"public_ingress": "true",
		"rollback_floor": "2026.1230.183732",
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("%s: %q, want %q", k, d[k], v)
		}
	}
	if strings.TrimSpace(d["rollback_floor_reason"]) == "" {
		t.Error("rollback_floor_reason is empty")
	}
	for _, k := range []string{
		"routes", "resources", "networks", "aliases", "replicas", "host",
		"public_name", "renamed_from", "ingress", "volumes", "binds",
		"exposure", "cap_add", "publishes", "publish_mode", "update_order",
		"stop_grace_period", "memory", "health_path", "health_cmd",
		"tls", "certificate_reload", "dns_resolver", "variants",
	} {
		if v, ok := d[k]; ok {
			t.Errorf("%s: %q; standalone daemon public-ingress declares no Swarm or platform-network key", k, v)
		}
	}
}

// Criterion 5: the internal registration listener, its port and its tasks
// name are gone from the code and the Dockerfile.
func TestNoInternalRegistrationAddressRemains(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() && strings.HasPrefix(e.Name(), ".") && path != "." {
			return filepath.SkipDir
		}
		code := strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go")
		if e.IsDir() || !(code || e.Name() == "Dockerfile") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, gone := range []string{"tasks.", "9443", "QITS_PUBLIC_REGISTER", "10.231.", "qits-private"} {
			if strings.Contains(string(raw), gone) {
				t.Errorf("%s still holds %q", path, gone)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// public-155 / qits-6061: public-ingress ships signed standalone Linux daemon
// binaries only. docker/Dockerfile keeps only the build, daemon, binary, and
// sbom stages (no UBI runtime image stage), and release.yml declares the
// go-library archetype with linux-amd64 and linux-arm64 daemon artifacts and no
// docker image.
func TestStandaloneDaemonPackagingDropsDockerRuntimeImage(t *testing.T) {
	dockerfile, err := os.ReadFile(filepath.Join("docker", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	df := string(dockerfile)
	for _, want := range []string{
		"AS build",
		"FROM build AS daemon",
		"FROM scratch AS binary",
		"FROM scratch AS sbom",
	} {
		if !strings.Contains(df, want) {
			t.Errorf("docker/Dockerfile missing %q", want)
		}
	}
	for _, gone := range []string{
		"ubi-minimal",
		"\nEXPOSE ",
		"setcap ",
		"\nUSER ",
		"\nENTRYPOINT ",
	} {
		if strings.Contains(df, gone) {
			t.Errorf("docker/Dockerfile still contains runtime image directive %q", gone)
		}
	}

	releaseYML, err := os.ReadFile(filepath.Join(".config", "qits", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	rel := string(releaseYML)
	for _, want := range []string{
		"archetype: go-library",
		"type: daemon, name: public-ingress-linux-amd64",
		"type: daemon, name: public-ingress-linux-arm64",
	} {
		if !strings.Contains(rel, want) {
			t.Errorf(".config/qits/release.yml missing %q", want)
		}
	}
	for _, gone := range []string{
		"archetype: go-service",
		"type: docker",
		"qits/public-ingress",
	} {
		if strings.Contains(rel, gone) {
			t.Errorf(".config/qits/release.yml still contains %q", gone)
		}
	}
}

// The per-address caps and rates need each client's own address. In standalone
// systemd mode the host socket unit binds 443 and 8443 directly on the host,
// and nothing in the Dockerfile or deployment declaration may name the removed
// QITS_PUBLIC_CLIENT_ADDRESSES (the start refuses it).
func TestTheServiceBindsClientAddressesDirectly(t *testing.T) {
	for _, f := range []string{filepath.Join("docker", "Dockerfile"), filepath.Join(".config", "qits", "deployments.yml")} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "QITS_PUBLIC_CLIENT_ADDRESSES") {
			t.Fatalf("%s names the removed QITS_PUBLIC_CLIENT_ADDRESSES", f)
		}
	}
	sock, err := os.ReadFile(filepath.Join("deploy", "systemd", "public-ingress.socket"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ListenStream=0.0.0.0:443", "ListenStream=0.0.0.0:8443"} {
		if !strings.Contains(string(sock), want) {
			t.Errorf("public-ingress.socket missing %q", want)
		}
	}
}

// The README states the worst case Budget computes with the defaults.
func TestTheMemoryFiguresAgree(t *testing.T) {
	t.Setenv("QITS_TRUST_ANCHORS", string(testpki.NewCA(t, "anchors").PEM))
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("~%d MiB", (cfg.Budget()+1<<19)>>20)
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), want) {
		t.Errorf("README.md does not state the worst case %s", want)
	}
}
