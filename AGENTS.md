# AGENTS.md: public-ingress-goservice

The platform's public ingress. README.md says what it does; this file is the rules for changing it.

## Build

    go vet ./... && go test ./...

No test skips: a test runs or fails.

## Rules

- **It dials nothing, ever** (qits-3523). It forwards a public request only down a socket a service
  opened. No idp token, no table fetch, no telemetry export. What it needs comes from the deployer
  at deploy time. A new outbound call breaks the owner's ruling; it is not a pact to add.
- **It shares no network with a private service.** `exposure: isolated`; services reach it at their
  project's public host. Never add `routes:`, `resources:` or a second listener for the services.
- **Only the public port is published**, 8443. Never publish 8080.
- **No auth bypass**, not even in tests: tests use a test CA and real certificates (`testpki`
  `CA.Stated` for a certificate that states paths). Missing anchors, or an endpoint table that is
  there but invalid, stop the start; no table is valid.
- **A certificate that states anything is judged by it alone** (qits-5263): a statement that is
  broken, of another host or another domain grants nothing and never falls back to the table.
  Memory of a statement never lets a request through and never opens a path.
- **Projects do not trust each other.** Every lookup takes the host of the connection
  (`server.HostOf`, `routing.Session.Host`), never the `Host` header alone. A new limit on
  everything together needs a part for each host (`internal/fair`), and a new use of memory needs a
  term in `internal/config` `Budget`.
- **The endpoint table is a contract with qits-deployments** (`internal/publicingress` there). A rule
  here that is stricter than the deployer's lets one approved file stop the ingress for every
  project. Change both, the deployer first.
- **Security fixes come over from qits-public-service** until qits-4989 removes it. README.md names
  the commit this copy started from. A fix made here usually belongs there too.
- **Contracts are the library's.** The call guard (`TestEveryCallHasAPact`) runs with no pacts, so
  any call site fails. Health probes stay out of any OpenAPI document.
- The platform's domain is never built in: the hosts come from the table and from the edge's own
  certificate (`*.public.<domain>`, `internal/hosts`).
