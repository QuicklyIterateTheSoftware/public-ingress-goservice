# public-ingress-goservice

The platform's public ingress (qits-5007). It serves one host for each project,
`https://<project>.public.<domain>:8443`, and on it only the paths that a service of that project
may publish and has registered. What a service may publish is stated in its workload certificate
(qits-5263): the deployer builds it from what the service declared and a person approved, and the
CA writes it in. A service whose certificate states nothing may publish nothing. Everything else is
refused, and a path that is not `open` answers only to a request with a valid download key (see
"Download keys").

It deploys as the application `public-ingress` (signed standalone Linux daemon binaries
`public-ingress-linux-amd64` and `public-ingress-linux-arm64`) of the project `public` onto a
standalone `public-endpoint` host (qits-5995 / qits-6061 / public-155).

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

- Every rule is per host, and what a service may publish comes from its workload certificate alone
  (qits-5263).
- The public port is 8443, and 443 has a second listener. Forwarded headers and redirects name the
  port of the listener that the client used.
- The protocol name of a registration is `public-ingress/1`, not `qits-public/1`.
- The projects share the limits so that none can use up another's part.
- The cookie signatures cover the host.
- A 421 leaves an HTTP/2 connection open.
- Download keys (qits-5197, in qits-public from `191345b`): the issuers are named per host, and a
  key is valid only on the host of its issuer.

## Hosts

The hosts served are every `<project>.public.<domain>` that is exactly one DNS label below a DNS name
`*.public.<domain>` of the ingress's own current certificate (it is read again when it changes). So a
new project needs no release of the ingress. The domain is never built in.

**An alias** (qits-5347): when that certificate also has the exact name `public.<project>.<domain>`,
beside `*.public.<domain>` of the same domain, this name is served as another name of
`<project>.public.<domain>`. It keeps the old address of a project working. Without the name in the
certificate there is no alias; a wildcard over it is not enough.

- Routes, access, download keys, cookies, limits, counts and the status are those of the host. An
  alias gives a client no second allowance.
- A service sees the name that the client used, in `Host` and the forwarded headers: installed
  clients refuse a link with another host than the one they asked.
- No service registers at an alias: such a handshake fails like one for a host that is not served.
- `public.public.<domain>` is the host of the project `public`, never an alias.

| Request | Answer |
|---|---|
| TLS server name (SNI) not served, or none | the handshake fails: `unrecognized_name` |
| `Host` (HTTP/2: `:authority`) is not exactly the server name, with no port or the public port of the listener | 421 |
| a path nothing on this host states, another project's included; a host with no service at all | 401 without a valid key of the host, else 404 |
| a path remembered of a certificate, whose service is not registered | 401 without a valid key of the host, else 503 with `Retry-After` |

An alias and its host are two names here: a request for one on a connection of the other gets 421. The
server name may be in upper case. The `Host` may not, nor end with a dot; browsers send neither.

All hosts share one address and one certificate, `*.public.<domain>`. So a browser may send a request
for one host over its HTTP/2 connection to another. It gets 421 and asks again on a new connection.

The service starts with no host and no service known, and serves what the certificates state.

## What the deployer hands over

In standalone mode (`--standalone`, managed by `public-ingress.service`), the deployer delivers the
public certificate, trust anchors, and signed binary updates over `public-ingress-mgmt/1` into
`/var/lib/public-ingress`:

| What | Standalone state file | Live reload |
|---|---|---|
| Its own certificate for `*.public.<domain>` | `/var/lib/public-ingress/tls.crt`, `/var/lib/public-ingress/tls.key` | live-reloaded in memory |
| The platform's trust anchors | `/var/lib/public-ingress/trust-anchors.pem` | live-reloaded in memory |
| Signed daemon binary update | staged in `/var/lib/public-ingress/updates/` | verified and applied by `public-ingress-updater.service` |

What a service may publish comes with the service, in its workload certificate: a new path or a new
project needs no release of the ingress. Only the ingress's own releases, its own certificate and
new trust anchors deploy it again. The CA writes URI names into the certificate (`publicgrant` of
qits-integrations-golib, one per path and one for an issuer):

    urn:qits:public:nodes.public.example.org/join?access=open&cookie=state
    urn:qits:public:nodes.public.example.org/join/sh?access=key
    urn:qits:public-issuer:nodes.public.example.org

The rules of a statement are the library's (`publicgrant`). One that breaks a rule grants nothing:

- The host is `<project>.public.<domain>` in lower case, the same for all names of a certificate.
- At most 32 paths, each once, of at most 200 characters. A path has segments of `a-z 0-9 . _ -`, each
  with a letter or digit first. Reserved, with all below them: `/`, `/q`, `/.well-known`, `/auth`,
  `/idp`, `/authorize`, `/token`, `/oauth`, `/oauth2`, `/oidc`.
- `access` is `open` or `key`, for every path.
- At most 4 different cookie names over all paths. Names of the platform's login cookies are refused.
- An issuer has at least one path.

One statement does not tell what the others have. So the ingress sees that two applications want the
same or nested paths of a host only when they claim them: the first one keeps its path (see
"Registration"). On two hosts they may have the same path. A browser counts the cookies of a whole
domain together, and the ingress has no limit on those of all services.

The first certificate of the ingress may be a temporary one.

## Registration

A service dials its own project's host, `QITS_PUBLIC_ENDPOINT_HOST` with `QITS_PUBLIC_ENDPOINT_PORT`,
and keeps one session.

- TLS 1.3 with ALPN `public-ingress/1`. The service shows its workload certificate, which must be
  signed by a trust anchor, name one application, and be valid for at most 24 h 10 min.
- The server name is the host of the session. The service may claim **on that host** exactly the paths
  that its certificate states, and only if the stated host is the session's and below the session's
  domain. A statement that is malformed, breaks a rule, or is of another host or another domain grants
  nothing (a WARN with `reason` `bad-statement`), and so does a certificate that states nothing.
  Another session of the same application, with another certificate, adds nothing to it.
- A session may stay on a host only if its certificate gives it a path there (the status principal
  besides). A claim is all or nothing. A certificate states one host, so a service with paths on two
  hosts needs a certificate and a session for each.
- The `registered` line has `source`, always `certificate`.
- Two applications that claim the same path (qits-5263, section 6): the one that holds it keeps it,
  the other gets `held-by-other`. The ingress logs one ERROR (`event` `conflict`, with `host`, `path`,
  `holder`, `claimant`) for each such pair until it is over: the claimant's sessions ended, or it got
  the path. At most 256 conflicts are listed.
- The session protocol is qits-public's: yamux, with JSON lines on the first stream. The service
  sends `claim` and `release`, and an issuer of the host `ended` and `issuer-keys` (see "Download
  keys"); the ingress answers `claimed` or `refused` (`not-declared`,
  `held-by-other`, `reserved`, `draining`, `certificate-expired`) and sends `goaway` when the service
  should dial again.
- A session with no granted claim ends after 10 s, and no session outlives its certificate.

**Status.** One application, `QITS_PUBLIC_STATUS_PRINCIPAL`, may send `{"op":"status"}` on the first stream,
on any served host. It needs no path there and claims nothing. The answer is one line:

```json
{"op":"status","status":{"startedAt":"2026-12-25T08:00:00Z","now":"2026-12-25T09:00:00Z","paths":[
  {"host":"nodes.public.example.org","path":"/join","principal":"application:nodes-control","live":true,
   "liveSince":"2026-12-25T08:00:03Z","sessions":2,"requests":123,"lastRequestAt":"2026-12-25T08:59:58Z",
   "source":"certificate"}],
 "conflicts":[{"host":"nodes.public.example.org","path":"/join","holder":"application:nodes-control",
   "claimant":"application:other","since":"2026-12-25T08:30:00Z"}]}}
```

- It has every live route, and every path that a live certificate states or that is remembered of
  one, sorted by host, path and principal, and nothing that a client sent. `source` is always
  `certificate`; `remembered: true` marks a path remembered of its application's newest certificate
  (`live: false` when its service is away).
- `conflicts` is always there, `[]` when there is none; `since` is when the conflict was first seen.
- `liveSince` stays the same when one session takes over from another. It starts again after a gap. The
  field is missing while no session is there, and `lastRequestAt` until the first request.
- `requests` counts what was forwarded since `startedAt`.
- One answer per session. A client that does not read it within 5 s loses the session (`status-unread`). The
  session ends after 10 s in any case, unless it holds a claim. A session that only read the status is not logged.
- From any other application `status` is an unknown op: ignored, and ten of them end the session.

The client is `public-ingress-golib` (package `publicingress`), which also defines the shared
control and status protocol types.

## Forwarding

- The longest path on a segment boundary wins. A path that a service could read in another way
  (`..`, `//`, `;`, `\`, `%2F`, `%25`, invalid UTF-8) answers 400, and so does a query with a raw space,
  control byte or non-ASCII byte.
- The service gets `Host` and `X-Forwarded-Host` as `<name>:8443`, `X-Forwarded-Port: 8443`,
  `X-Forwarded-Proto: https`, `Forwarded: for="_hidden";host="<name>:8443";proto=https` and
  `X-Qits-Public-Prefix`. `<name>` is the host or the alias that the client used. On the listener of
  443 the port is 443, and `<name>` stands alone. Name and port come from the connection, not from the
  client's `Host`: a request on 8443 without a port is shown with it. Client headers of these kinds are removed first, and so are `X-Qits-*` and
  names with `_`. The client's address is not passed on.
- `Answer-Signature` is a service's signature over its answer, for clients that know its key and do not
  want to trust this service, which ends the TLS. It passes when it is an Ed25519 signature in base64url: 86 characters.
  `TestAnAnswerOfNodesControlArrivesWithItsSignature` sends a recorded answer of nodes-control through.
- Response headers pass only from an allowlist, each written anew. `Date`, `Server`,
  `Docker-Content-Digest` and the service's `Strict-Transport-Security` are dropped quietly without
  a warning or count; other dropped headers log a WARN on the first drop per session and are counted
  in `session-end` (`droppedHeaders`). `Strict-Transport-Security` and a
  `Content-Security-Policy` with `frame-ancestors 'none'` and `sandbox` are always added. So a page
  has no origin of its own: no cookies or storage in scripts, no popups.
- `Location`: on the name and port of the request only a path under the service's prefix passes, and
  the client gets it without the host. The other public port, and the host when the client used its
  alias, lead to the same routes: the path must be under the prefix there too, and the URL stays
  absolute. Another port on these names is dropped. Any other host needs `https`.
- Protocol upgrades and 1xx answers are not forwarded. Server-sent events are; something has to be
  sent every 60 s, and every request ends after 5 minutes.

## Paths, access and memory

- **The access of a request** for a path on a host comes from the application that holds its route
  (the longest claimed prefix that covers it): the longest path covering it that the certificates of
  **all live sessions of that application on that host** state, claimed or not, and `key` when two of
  them differ there (an old and a new task that overlap). Another application's statements never
  count. Memory does not change the access of a path whose application has a live session. A path that no
  session holds is `key` too when it is remembered, else nothing (401).
- **Memory.** Per host and application the ingress remembers the statement of the newest certificate
  (by its NotBefore) until its NotAfter, at most 24 h; a newer certificate replaces it. A remembered
  path only turns the 401 or 404 of a path whose service is away into a 503 (401 first without a
  key). It never lets a request through and never opens a path or changes an access. At most 128
  are remembered; past it one with no live session goes, the one that ends first. A session's end
  takes its live statement; the remembered one stays.
- **After a start** the ingress knows no certificate yet. For 30 s (`QITS_PUBLIC_HOLD_WINDOW`) a
  request for a path that nothing knows is held as one for a remembered path (same limits), and is
  checked for its key after the hold: still unknown, it gets 401. So a restart holds requests until
  the services are back.
- **Cookies** are those that the certificate of the session that gets the request states for its
  claimed prefix.

## Download keys

qits-5197, carried over from qits-public (public-138): no public path is to answer a stranger. A path
that is not `open` on its host answers only to a request that carries a valid download key of an
issuer **of that host**. A certificate states `open` or `key` for each path; there is no default.

- **The key.** `qk1.<kid>.<payload>.<sig>`, unpadded base64url, 135 characters: `kid` is the first
  8 bytes of the sha256 of the issuer's Ed25519 public key; `payload` the key id (16 bytes) and the
  expiry (8 bytes, big-endian Unix seconds); `sig` the Ed25519 signature over
  `qits-download-key/1\n<kid>.<payload>`. The format is `downloadkey` of qits-integrations-golib; an
  issuer signs with it and puts the key into its join token (`<prefix><key>~<secret>`), so a key
  alone joins nobody. The ingress checks it offline (`internal/keys`): it dials nothing to ask.
- **Which paths.** A certificate states `access=open` or `access=key` for each path. The longest
  path covering the request decides (see "Paths, access and memory"): `/join` may be open and
  `/join/sh` key. A path nothing on the host covers needs a key too, so a stranger learns neither
  the host's paths nor which service is up.
- **Which issuers.** A service whose certificate says `urn:qits:public-issuer:<host>`. At most 16
  issuers are held at once over all hosts (`keys.MaxIssuers`); the lines of a 17th are refused
  (`reason` `issuers-full`, a strike). An issuer's keys and ended ids are forgotten when a newer
  certificate of its application on that host no longer names it an issuer (an older one may then
  send no more), and when the latest certificate that named it ends.
- **When.** After the TLS and HTTP checks (server name, 421, 405, the address rate's 429, the 400 of
  a non-canonical path) and before the route lookup: without a valid key a request gets neither a
  404 nor a 503 nor a forward, and no service is asked.
- **Where it is read**, first found wins: the header `Qits-Key`, the password of basic auth (any
  user), the query parameter `k`. All three are removed from every request before it is forwarded,
  open paths too: the `Qits-Key` header, an `Authorization` of the `Basic` scheme (another scheme
  stays), every `k` pair of the query (the rest of the query goes on unchanged). A key is never
  logged, nor is a query.
- **The answers.** Every answer to a request with a valid key, on an open path too, carries
  `Referrer-Policy: no-referrer` and `Cache-Control: private, no-store`, over the service's own. A
  wrong key on an open path is no refusal: the request goes on as without one. Every refusal (missing,
  malformed, unknown kid, bad signature, expired, ended, an issuer of another host) gets the same `401`
  with `Content-Type: text/plain; charset=utf-8`, the body `401 a valid key is required` and the
  constant `WWW-Authenticate: Basic realm="qits"` (docker and curl send basic auth only after it).
- **The limit of refusals.** 10 refused keys a minute per address and host (an IPv4 address or an
  IPv6 /64, a token bucket with a burst of 10); past it that address's requests to that host without
  a valid key answer `429` (`Retry-After: 6`) until the bucket refills. A valid key spends nothing and
  still passes. An address has this allowance on each host, so a page of one project that makes its
  visitors send wrong keys does not lock them out of another project. At most 16 384 buckets are
  held (4 MiB), shared between the hosts like the other limits (`internal/fair`): half reserved in
  equal parts. Past its room a host's new addresses share one bucket of that host; a bucket that is
  full again may go, one still limited is never forgotten to make room.
- **How the keys arrive.** Over the registration session of an issuer of the session's host, after
  the session's first granted claim, two control lines:
  `{"op":"ended","ended":[{"id":"<22-character key id>","until":<Unix seconds>}, ...]}` (1 to 256
  entries) and `{"op":"issuer-keys","keys":["<base64url 32-byte Ed25519 public key>", ...]}` (1 to
  4). The client is `public-ingress-golib` with `Options.Issuer`: it sends its whole
  ended backlog first, then `issuer-keys`, then each key id as it ends (a token redeemed or revoked).
  A public key verifies only once it came in `issuer-keys`, so after a restart of the ingress, which
  forgets everything, no used key verifies. An accepted `issuer-keys` line replaces that issuer's
  whole set of public keys on that host with exactly the keys in the line: a key left out stops
  verifying at once, so an issuer withdraws a leaked signing key by rotating, and one that rotates
  sends the old key along with the new while keys signed by the old one are still live. Per host and
  issuer at most 4096 ended key ids are held (the nearest `until` goes first; each is dropped once
  its `until` has passed, and an `until` in the past is ignored). The set and the ended ids stay when
  the session ends, so keys keep verifying while the issuer dials again; a replacing line leaves the
  ended ids alone; they go when the issuer's latest certificate ends.
- **Per host.** What an issuer sends counts on the host of its session only. A key verifies only
  with the public keys that an issuer of the request's host sent over a session on that host. An
  application that is an issuer on one host and has paths on another is no issuer there.
- A line from a principal that is no issuer of the session's host, before the first granted claim,
  malformed (bad base64, wrong length, too many entries, an `until` that is no integer), or of a new
  issuer while 16 are held changes nothing and is a strike (the ten strikes of a session); an
  accepted line is none. Lines `event`: `issuer-keys` (with `kids`) and `refused` with `reason`
  `issuer-line-not-issuer`, `issuer-line-before-claim`, `issuer-line-malformed` or `issuers-full`,
  limited per session like the other lines.
- **Memory.** Each issuer of a host holds at most ~550 KiB (4096 ended ids), counted as 1 MiB in
  `Budget`, which counts 16 of them.

## Cookies

Other hosts of the domain, other projects' too, can plant cookies in a browser. So no cookie passes
because of its name.

- A service sets only the cookie names that its certificate states for the path. The ingress writes
  the cookie as `__Secure-qp<hash of the path>-<name>` with `Path=<path>`, `Secure`, `HttpOnly`,
  `SameSite`, no `Domain`, 30 days at most, and a signature.
- The browser gets a secret, the cookie `__Host-qpb`, one per host.
- The signature covers the host, the path, the name, the value, the browser's secret and the time.
  Only a cookie whose signature holds reaches the service. All others stay behind, the platform's
  session cookie included.
- The key comes from the certificate's private key. A new certificate with a new key makes the old
  cookies invalid after the next start.

## Limits, and how projects share them

Everything a client can fill has a limit. A limit cannot be switched off. The two public listeners
share every one, so a client that uses both gets no more, and the memory below is for both.

Some limits are for all projects together: the memory of one container is behind them. Each is
shared in the same way (`internal/fair`). **Half is reserved, in equal parts, one for each host. No
other host can take it, used or not. The other half goes to whoever comes first.** The hosts that
share are those with a session of a service now: only a certificate of the CA opens a session, so a
stranger who names a host in SNI adds none, and the state kept for hosts that share nothing is
shared by all of them. When a host comes or goes, the parts change from the next request on; a
healthy request is never ended for it. An application that may not hold a session on the host takes
nothing of the host's part.

| Limit | All | Reserved for a host, with 4 hosts | When a host has no place |
|---|---|---|---|
| Forwarded requests | 64 | 8 | wait up to 2 s, then 503 |
| Buckets of refused download keys | 16 384 | 2 048 | new addresses of the host share one bucket |
| Requests that wait | 64 | 8 | 503 |
| Requests held after a start | 64 | 8 | 503 |
| Public connections | 256 | 32 | the longest idle one of a host above its part closes |
| Sessions of services | 128 | 16 | the registration is closed |
| Open streams to services | 128 | 16 | 503 |

- A host above its part may lose a request only if that one is stalled on its client, and only to a
  host that has fewer. A healthy request is never ended.
- With 32 hosts or more a host has one reserved request, and less is left for all. With more than 64
  it has none. Raise the limits and the memory before that.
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

**Memory.** `internal/config` `Budget` adds up the worst case of all limits: ~297 MiB, with 16
issuers of download keys (1 MiB each), a certificate's statement (8 KiB) for each session and each
of the 128 remembered applications, 256 conflicts, and a status answer of 4 MiB. The number of hosts
does not change it. When a cgroup memory limit is present (352 MiB reference budget), the service
sets the Go heap's soft limit to 85 % of that (299 MiB) and refuses to start when the worst case
does not fit.

## No connection out

A public-endpoint host still has network routes out through the internet. So the daemon locks its
own UID before serving:

1. In standalone systemd mode (`deploy/systemd/public-ingress.service`), `ExecStartPre=+` runs
   `/usr/local/bin/public-ingress lock-egress --user public-ingress` as root to install per-UID
   nftables rules (`table inet public_ingress`) blocking every new outbound connection for the
   `public-ingress` user while permitting established replies and loopback.
2. The service itself starts directly as the unprivileged `public-ingress` user with zero
   capabilities (`CapabilityBoundingSet=`, `AmbientCapabilities=`, `NoNewPrivileges=yes`).
3. Before serving, it verifies that it holds no privilege and tries connections that must fail:
   the gateway, DNS, an address beyond the route, IPv6. A TCP connection counts as blocked only
   when the rules' own reject ends it: the ICMP error "administratively prohibited", sent by the
   host's own address. The kernel limits how many ICMP errors it sends, so an attempt that hears
   nothing in 250 ms is made again, up to 10 times. Any other answer, or silence in every attempt,
   stops the start. UDP counts as blocked only on EPERM. The check usually takes milliseconds, at
   worst 2.5 s.

Any failed step stops the start, and no setting skips it. The check runs every minute. An open
connection logs ERROR (`egress-open`) and readiness is DOWN.

## Listeners and logs

| Port | What | Reachable from |
|---|---|---|
| 443 | TLS, HTTP/2 and HTTP/1.1, and the registration, as the public port 443 | the internet, bound via `public-ingress.socket` |
| 8443 | TLS, HTTP/2 and HTTP/1.1, and the registration, as the public port 8443 | the internet, bound via `public-ingress.socket` |
| 127.0.0.1:8080 / Unix socket | `/q/health/live`, `/q/health/ready` | loopback and local updater health socket only |

Both public ports always listen via systemd socket activation; if one cannot, the service does not
start. A service may register over either.

It writes JSON lines to standard output, nothing else. Look for `event`: `registered`, `refused` (with
`reason`), `issuer-keys`, `handover`, `release`, `evicted`, `session-end`, `egress-open`, and every 5 minutes
`summary` with the counts (among them `keysRefused`, the 401s for want of a valid key, and
`keysLimited`, the 429s of the refused-key limit). `aliasRequests` is how many requests used an alias,
and `alias` splits them by host and path of the service, whatever the answer was; `unmatched` are those
that matched no route. They show when an old address is no longer used. A 421 is not among them. Lines
about a session have its `host`. A 404 and a 401 are only counted.

## A release

A release ships signed `public-ingress-linux-amd64` and `public-ingress-linux-arm64` daemon
binaries (no Docker image). `qits-deployments-goservice` stages the signed binary onto the
`public-endpoint` over `public-ingress-mgmt/1`; `public-ingress-updater.service` verifies the
Ed25519 signature offline, atomically swaps `/usr/local/bin/public-ingress`, restarts
`public-ingress.service`, and checks `/q/health/live` over the local Unix health socket (rolling
back on failure). On SIGTERM the old daemon drains running requests for up to 10 s; for its first
30 s the new daemon holds a request for a path whose service is not yet back up to 10 s while the
services dial again.

## Settings

The deployer sets the certificate and the anchors. Everything else has a default. Some names start
with `QITS_PUBLIC_`, as in qits-public.

| Variable | Default | What |
|---|---|---|
| `QITS_PUBLIC_ADDR`, `QITS_PUBLIC_PORT` | `:8443`, `8443` | The first public listener, and the port the public dials for it. |
| `QITS_PUBLIC_SECOND_ADDR`, `QITS_PUBLIC_SECOND_PORT` | `:8444`, `443` | The same for the second. The ports only say what a `Host` may name; the deployment publishes. |
| `QITS_HTTP_ADDR` | `:8080` | The listener of the health check. |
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

- The daemon itself runs in standalone systemd mode on a `public-endpoint` host. The tests do not
  need one.
- `internal/story` runs the whole service in one process with two test CAs and small services.
  `alias_test.go` there has the alias and the two listeners, `hosts_test.go` the rules between hosts, `certificates_test.go` those of the certificates'
  statements (`testpki` `CA.Stated` writes them into a workload certificate).
- The browser tests need `chrome-headless-shell` (`npx playwright install chromium-headless-shell`)
  and fail without it. A web proxy of the machine does not matter: they switch it off for Chrome.
- `internal/contracts` needs libpact_ffi (see the README of qits-integrations-golib). The service
  makes no call and has no API, so it has no pacts, no golden masters and no OpenAPI document.
- `deployment_test.go` holds the deployment declaration, Dockerfile, release configuration, and
  memory figures to standalone daemon-only packaging with no Swarm keys or Docker runtime image.
