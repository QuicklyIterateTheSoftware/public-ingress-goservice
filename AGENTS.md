# AGENTS.md: public-ingress-goservice

The platform's public ingress. README.md says what it does; this file is the rules for changing it.

## Build

    go vet ./... && go test ./...

No test skips: a test runs or fails.

## Rules

- **It dials nothing, ever** (qits-3523). It forwards a public request only down a socket a service
  opened. No idp token, no fetch of what a service may publish, no telemetry export. What it needs
  comes from the deployer at deploy time. A new outbound call breaks the owner's ruling; it is not a
  pact to add.
- **It shares no network with a private service.** It runs as a standalone daemon on a
  `public-endpoint` host (no Docker image, no Swarm service); services reach it at their project's
  public host. Never add `routes:`, `resources:`, Swarm keys, or a listener for the services alone.
- **Only the public ports are exposed**, 443 and 8443 (`deploy/systemd/public-ingress.socket`).
  Never expose 8080 publicly. Both listeners share one `Front` and one handler: a limit of one
  listener alone would double what a client may use.
- **No auth bypass**, not even in tests: tests use a test CA and real certificates (`testpki`
  `CA.Stated` for a certificate that states paths). Missing anchors stop the start.
- **A service is judged by its own certificate alone** (qits-5263): a certificate that states nothing,
  and a statement that is broken, of another host or another domain, grant nothing.
  Memory of a statement never lets a request through and never opens a path.
- **Projects do not trust each other.** Every lookup takes the host of the connection
  (`server.HostOf`, `routing.Session.Host`), never the `Host` header alone. An alias
  (`server.AskedOf(r).Name`) is only for what the service and the client read, never for a decision, a
  key of a map or a limit. A new limit on
  everything together needs a part for each host (`internal/fair`), and a new use of memory needs a
  term in `internal/config` `Budget`.
- **Two contracts with qits-deployments.** What a certificate may state is `publicgrant` of
  qits-integrations-golib: a rule belongs there, not here, or an approved path is refused only here.
  The JSON of the status answer (README.md, "Status") is read by the deployer: do not rename or drop a
  field.
- **Security fixes come over from qits-public-service** until qits-4989 removes it. README.md names
  the commit this copy started from. A fix made here usually belongs there too.
- **Contracts are the library's.** The call guard (`TestEveryCallHasAPact`) runs with no pacts, so
  any call site fails. Health probes stay out of any OpenAPI document.
- The platform's domain is never built in: the hosts come from the edge's own certificate
  (`*.public.<domain>`, `internal/hosts`).
