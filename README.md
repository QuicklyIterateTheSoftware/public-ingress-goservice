# public-ingress-goservice

The platform's public ingress (qits-5007). It serves one host for each project,
`https://<project>.public.<domain>:8443`, and on it only the paths that a service of that project
declared, a person approved, and the service has registered. Everything else is refused.

It deploys as the application `public-ingress` (image `qits/public-ingress`) of the project `public`.

**It shares no network with a private service and opens no connection of its own** (qits-3523). A
service reaches it at its project's public host, through the internet, like any client. Public
requests travel down the session that the service opened. So a compromise of the ingress reaches no
private service.

## Where the code comes from

This is a copy of qits-public-service at commit `8cebb5774676a22560aead4b74e2965448e204fd`, changed
to serve many hosts. Both run until qits-4989 removes qits-public. Until then a security fix in one
has to be carried over to the other:

    git -C <qits-public-service> log 8cebb577..origin/main

The README of that commit has the measurements behind the limits. What differs here:

- The endpoint table names hosts, and every rule is per host.
- The public port is 8443, and forwarded headers and redirects name it.
- The protocol name of a registration is `public-ingress/1`, not `qits-public/1`.
- The projects share the limits so that none can use up another's part.
- The cookie signatures cover the host.
- A 421 leaves an HTTP/2 connection open.

## Hosts

| Request | Answer |
|---|---|
| TLS server name (SNI) not in the table, or none | the handshake fails: `unrecognized_name` |
| `Host` (HTTP/2: `:authority`) is not exactly the server name, with no port or the public port | 421 |
| a path that the table does not have on this host, another project's included | 404 |
| a path in the table whose service is not registered | 503 with `Retry-After` |

The server name may be in upper case. The `Host` may not, nor end with a dot; browsers send neither.

All hosts share one address and one certificate, `*.public.<domain>`. So a browser may send a request
for one host over its HTTP/2 connection to another. It gets 421 and asks again on a new connection.

An empty table is valid: the service starts and refuses every client.

## What the deployer hands over

| What | Variable | A change |
|---|---|---|
| The endpoint table | `QITS_PUBLIC_ENDPOINT_TABLE` | deploys the ingress again |
| Its own certificate for `*.public.<domain>` | `QITS_TLS_CERT_FILE`, `QITS_TLS_KEY_FILE` | deploys the ingress again |
| The platform's trust anchors | `QITS_TRUST_ANCHORS` | deploys the ingress again |

```json
{"version":1,"hosts":[{"host":"nodes.public.example.org","project":"nodes","endpoints":[
  {"path":"/join","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":["state"]}]}]}
```

The start is refused when the table is missing or breaks a rule:

- Version 1, no unknown field, no field twice.
- A host is `<project>.public.<domain>` in lower case, the same domain for all, each host once.
- A path has segments of `a-z 0-9 . _ -`. Reserved, with all below them: `/`, `/q`, `/.well-known`,
  `/auth`, `/idp`, `/authorize`, `/token`, `/oauth`, `/oauth2`, `/oidc`.
- On one host no two applications overlap. On two hosts they may have the same path.
- An application has at most 4 different cookie names, and all endpoints together at most 31
  cookies. A browser counts the cookies of a whole domain together. Names of the platform's login
  cookies are refused.

At the start it logs a WARN for each host that the certificate does not cover. The first
certificate may be a temporary one.

## Registration

A service dials its own project's host, `QITS_PUBLIC_ENDPOINT_HOST` with `QITS_PUBLIC_ENDPOINT_PORT`,
and keeps one session.

- TLS 1.3 with ALPN `public-ingress/1`. The service shows its workload certificate, which must be
  signed by a trust anchor, name one application, and be valid for at most 24 h 10 min.
- The server name is the host of the session. The service may claim only the paths that the table
  gives its application **on that host**. A claim is all or nothing. A service with endpoints on two
  hosts opens two sessions.
- The session protocol is qits-public's: yamux, with JSON lines on the first stream. The service
  sends `claim` and `release`; the ingress answers `claimed` or `refused` (`not-declared`,
  `held-by-other`, `reserved`, `draining`, `certificate-expired`) and sends `goaway` when the service
  should dial again.
- A session with no granted claim ends after 10 s, and no session outlives its certificate.

**Status.** One application, `QITS_PUBLIC_STATUS_PRINCIPAL`, may send `{"op":"status"}` on the first stream,
on any host of the table. It needs no path there and claims nothing. The answer is one line:

```json
{"op":"status","status":{"startedAt":"2026-12-25T08:00:00Z","now":"2026-12-25T09:00:00Z","paths":[
  {"host":"nodes.public.example.org","path":"/join","principal":"application:nodes-control","live":true,
   "liveSince":"2026-12-25T08:00:03Z","sessions":2,"requests":123,"lastRequestAt":"2026-12-25T08:59:58Z"}]}}
```

- It has every endpoint of the table, sorted by host and path, and nothing that a client sent.
- `liveSince` stays the same when one session takes over from another. It starts again after a gap. The
  field is missing while no session is there, and `lastRequestAt` until the first request.
- `requests` counts what was forwarded since `startedAt`.
- One answer per session. A client that does not read it within 5 s loses the session (`status-unread`). The
  session ends after 10 s in any case, unless it holds a claim. A session that only read the status is not logged.
- From any other application `status` is an unknown op: ignored, and ten of them end the session.

The client is `publicclaim` of qits-integrations-golib. Its defaults are those of qits-public: the
protocol name, the address and the public host (with `:8443`) have to be set.

## Forwarding

- The longest path on a segment boundary wins. A path that a service could read in another way
  (`..`, `//`, `;`, `\`, `%2F`, `%25`, invalid UTF-8) answers 400, and so does a query with a raw space,
  control byte or non-ASCII byte.
- The service gets `Host` and `X-Forwarded-Host` as `<host>:8443`, `X-Forwarded-Port: 8443`,
  `X-Forwarded-Proto: https`, `Forwarded: for="_hidden";host="<host>:8443";proto=https` and
  `X-Qits-Public-Prefix`. Client headers of these kinds are removed first, and so are `X-Qits-*` and
  names with `_`. The client's address is not passed on.
- `Answer-Signature` is a service's signature over its answer, for clients that know its key and do not
  want to trust this service, which ends the TLS. It passes when it is an Ed25519 signature in base64url: 86 characters.
  `TestAnAnswerOfNodesControlArrivesWithItsSignature` sends a recorded answer of nodes-control through.
- Response headers pass only from an allowlist, each written anew. `Strict-Transport-Security` and a
  `Content-Security-Policy` with `frame-ancestors 'none'` and `sandbox` are always added. So a page
  has no origin of its own: no cookies or storage in scripts, no popups.
- `Location`: on its own host only a path under the service's prefix passes, and an absolute URL must
  name the public port (without a port it means 443, another service). Any other host needs `https`.
- Protocol upgrades and 1xx answers are not forwarded. Server-sent events are; something has to be
  sent every 60 s, and every request ends after 5 minutes.

## Cookies

Other hosts of the domain, other projects' too, can plant cookies in a browser. So no cookie passes
because of its name.

- A service sets only the cookie names that its endpoint declares. The ingress writes the cookie as
  `__Secure-qp<hash of the path>-<name>` with `Path=<path>`, `Secure`, `HttpOnly`, `SameSite`, no
  `Domain`, 30 days at most, and a signature.
- The browser gets a secret, the cookie `__Host-qpb`, one per host.
- The signature covers the host, the path, the name, the value, the browser's secret and the time.
  Only a cookie whose signature holds reaches the service. All others stay behind, the platform's
  session cookie included.
- The key comes from the certificate's private key. A new certificate with a new key makes the old
  cookies invalid after the next start.

## Limits, and how projects share them

Everything a client can fill has a limit. A limit cannot be switched off.

Some limits are for all projects together: the memory of one container is behind them. Each is
shared in the same way (`internal/fair`). **Half is reserved, in equal parts, one for each host. No
other host can take it, used or not. The other half goes to whoever comes first.** An application
that the host's table does not name takes nothing of the host's part.

| Limit | All | Reserved for a host, with 4 hosts | When a host has no place |
|---|---|---|---|
| Forwarded requests | 64 | 8 | wait up to 2 s, then 503 |
| Requests that wait | 64 | 8 | 503 |
| Requests held after a start | 64 | 8 | 503 |
| Public connections | 256 | 32 | the longest idle one of a host above its part closes |
| Sessions of services | 128 | 16 | the registration is closed |
| Open streams to services | 128 | 16 | 503 |

- A host above its part may lose a request only if that one is stalled on its client, and only to a
  host that has fewer. A healthy request is never ended.
- With 32 hosts or more a host has one reserved request, and less is left for all. With more than 64
  it has none. The service logs
  a WARN then. Raise the limits and the memory before that.
- These have a limit for each application or address too: 32 requests and 16 sessions for an
  application, 16 requests for a session, 32 connections for a client address. One address holds at
  most a quarter of an application or a session. A few addresses can therefore fill one application,
  but not another project. More than that needs protection in front of the node.
- **A client address has its allowance on each host, and twice that over all hosts**: 8 requests at
  once and 50 a second (100 in a burst) on one host, 16 and 100 (200) in all. An IPv6 address counts by
  its /64. A /56 and a /48 may hold 16 requests on one host and 32 in all. So a page of one project
  that sends requests without end does not use up its visitor's allowance on another project's host.
  Of the requests that wait, one address holds at most a quarter on one host and half in all.
- **A small request body gets no place before it is whole**, or its first 8 KiB are here
  (`internal/proxy/smallbody.go`). So a few addresses that send a few bytes and then wait take no
  places. 256 bodies may be on their way at once, half of them reserved in equal parts for the hosts, 8
  of one address on a host; one more gets 503. So **32 addresses can fill these places**, and a small body of
  somebody else then gets 503 until one is free. Whoever sends it has to be able to repeat it, as a machine that joins can.
- **An upload that brings less than 8 KiB in 10 s, and is not at its end, gets 408.** So a client cannot
  send a little and wait for an answer before it sends the rest, and one below 820 bytes a second fails.
- A request whose service has answered gives its place back, also when its body never ends. When all
  streams of a session are in use, a request waits up to 2 s for one. A service closes the stream of such a
  request half a second after its answer, so for that time it still counts for its address, and only there.
- Before the TLS handshake ends, the name is only what the client says. So handshakes (256) and
  waiting registrations (512) are shared by client address, not by project. A workload on the same
  node as a service can delay that service's registration.

**Memory.** `internal/config` `Budget` adds up the worst case of all limits: ~277 MiB. The number of
hosts does not change it. The deployment has `memory: 336m`. The service sets the Go heap's soft limit
to 85 % of that and refuses to start when the worst case does not fit.

## No connection out

A container that publishes a port can still route out through the host. So the service locks itself:

1. The image runs as user 1001. Only the binary gains `NET_ADMIN`, from a file capability, and the
   deployment grants it (`cap_add: NET_ADMIN`). As root or outside a container it does not start.
2. It installs nftables rules in its own network namespace (table `inet public_ingress`). Answers and
   loopback pass. Every new connection out is blocked, name lookups too.
3. It tries connections that must fail: the gateway, DNS, an address beyond the route, IPv6.
4. It drops every capability, sets `no_new_privs` and executes itself again, so nothing in the
   process can change the rules. Then it checks again and serves.

Any failed step stops the start, and no setting skips it. The check runs every minute. An open
connection logs ERROR (`egress-open`) and readiness is DOWN.

## Listeners and logs

| Port | What | Reachable from |
|---|---|---|
| 8443 | TLS, HTTP/2 and HTTP/1.1, and the registration | the internet, on the node's port 8443 |
| 8080 | `/q/health/live`, `/q/health/ready` | the container itself |

It writes JSON lines to standard output, nothing else. Look for `event`: `registered`, `refused` (with
`reason`), `handover`, `release`, `evicted`, `session-end`, `egress-open`, and every 5 minutes
`summary` with the counts. Lines about a session have its `host`. A 404 is only counted.

## A release

A host port has one owner, so a release stops the old task first. The ingress is dark for the drain
(up to 10 s) and about 2 to 5 s more, for every project at once. For its first 30 s a new task holds a
request for a declared path up to 10 s while the services dial again.

## Settings

The deployer sets the table, the certificate and the anchors. Everything else has a default. Some
names start with `QITS_PUBLIC_`, as in qits-public.

| Variable | Default | What |
|---|---|---|
| `QITS_PUBLIC_PORT` | `8443` | The port the public dials. |
| `QITS_PUBLIC_ADDR`, `QITS_HTTP_ADDR` | `:8443`, `:8080` | The listeners. |
| `QITS_TLS_RELOAD_INTERVAL` | `1m` | How often the certificate files are read again. |
| `QITS_PUBLIC_DRAIN_TIMEOUT` | `10s` | How long running requests may finish at the stop. |
| `QITS_PUBLIC_HOLD_WINDOW`, `QITS_PUBLIC_HOLD_MAX` | `30s`, `10s` | The hold after a start. |
| `QITS_PUBLIC_TASK_ID` | the host name | Names this task to the services. |
| `QITS_PUBLIC_STATUS_PRINCIPAL` | `application:qits-deployments-goservice` | The one application that may read the status. |
| `QITS_PUBLIC_SUMMARY_INTERVAL` | `5m` | How often `summary` is written. |
| `QITS_PUBLIC_MAX_REQUESTS`, `_PER_PRINCIPAL`, `_PER_SESSION`, `_PER_SOURCE` | `64`, `32`, `16`, `8` | Forwarded requests at once. `_PER_SOURCE` is for one address on one host, at most a quarter of all. |
| `QITS_PUBLIC_MAX_CONNECTIONS`, `_PER_SOURCE` | `256`, `32` | Public connections. |
| `QITS_PUBLIC_MAX_SESSIONS`, `_PER_PRINCIPAL` | `128`, `16` | Sessions of services. |
| `QITS_PUBLIC_MAX_HANDSHAKES`, `_PER_SOURCE` | `256`, `16` | TLS handshakes at once. |
| `QITS_PUBLIC_MAX_PENDING`, `_PER_SOURCE` | `512`, `64` | Registrations that wait for their certificate. |
| `QITS_PUBLIC_MAX_REGISTERING` | `64` | Certificate checks at once. |
| `QITS_PUBLIC_MAX_REQUEST_DURATION` | `5m` | Every request ends then. |
| `QITS_PUBLIC_BODY_TIMEOUT`, `QITS_PUBLIC_MIN_TRANSFER_RATE` | `30s`, `1024` | How slow a client may send or read. |
| `QITS_PUBLIC_HANDSHAKE_TIMEOUT`, `_CERT_TIMEOUT`, `_SLOT_WAIT`, `_FIRST_CLAIM_TIMEOUT` | `10s`, `3s`, `5s`, `10s` | How long a client may take. |
| `QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY` | `24h10m` | The longest life of a service's certificate; it can only be shorter. |
| `QITS_PUBLIC_HANDSHAKE_FAILURE_BURST`, `_REFILL` | `20`, `3s` | Log lines for failed registrations of one address. |

`internal/config` has the bounds. A value outside them stops the start.

## Building and tests

    go vet ./... && go test ./...

- The service itself starts only in its container. The tests do not need one.
- `internal/story` runs the whole service in one process with two test CAs and small services.
  `hosts_test.go` there has the rules between hosts.
- The browser tests need `chrome-headless-shell` (`npx playwright install chromium-headless-shell`)
  and fail without it. A web proxy of the machine does not matter: they switch it off for Chrome.
- `internal/contracts` needs libpact_ffi (see the README of qits-integrations-golib). The service
  makes no call and has no API, so it has no pacts, no golden masters and no OpenAPI document.
- `deployment_test.go` holds the deployment to isolated, one port, and the memory figures above.
