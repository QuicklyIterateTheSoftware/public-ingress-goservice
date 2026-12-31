# public-ingress: multi-arch static Go daemon binaries and SBOM (public-155 / qits-6061).
#
# Export the standalone Linux binaries (`--target binary`) or SBOM (`--target sbom`) from the
# repository root:
#
#     docker build -f docker/Dockerfile --target binary --output out \
#       --build-arg QITS_DOMAIN=<domain> \
#       --secret id=qits-client-id,src=<file> --secret id=qits-client-secret,src=<file> .
#
# MODULES COME THROUGH THE PLATFORM, never from proxy.golang.org: GOPROXY is the platform
# registry's hosted modules, then registry.qits's cache of proxy.golang.org, then off. Without
# GOPROXY and GONOSUMDB build args, both are derived from QITS_DOMAIN. Both hosts are gated: the
# RUN that downloads turns the two secrets into a netrc (login = id, password = secret). go.mod and
# go.sum are copied first, so the download is a cached layer until they change, and the build runs
# with GOPROXY=off.

ARG QITS_DOMAIN=wohlben.eu

# --- build: download modules and prepare source -------------------------------------------------
FROM registry.qits.${QITS_DOMAIN}/hub/library/golang:1.27 AS build
ARG QITS_DOMAIN
ARG GOPROXY
ARG GONOSUMDB
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=qits-client-id \
    --mount=type=secret,id=qits-client-secret \
    set -eu; \
    GOPROXY="${GOPROXY:-https://registry.qits.$QITS_DOMAIN/artifacts/go/go,https://registry.qits.$QITS_DOMAIN/artifacts/go/golang,off}"; \
    GONOSUMDB="${GONOSUMDB:-qits.$QITS_DOMAIN}"; \
    export GOPROXY GONOSUMDB; \
    id="$(cat /run/secrets/qits-client-id 2>/dev/null || true)"; \
    secret="$(cat /run/secrets/qits-client-secret 2>/dev/null || true)"; \
    if [ -n "$secret" ]; then \
      NETRC=/tmp/qits-netrc; export NETRC; \
      (umask 077; printf 'machine registry.qits.%s login %s password %s\n' \
        "$QITS_DOMAIN" "$id" "$secret" > "$NETRC"); \
    fi; \
    status=0; \
    go mod download || status=$?; \
    rm -f /tmp/qits-netrc; \
    exit "$status"
COPY . .

# --- standalone daemons, a file per architecture (public-153 / qits-5995 / public-155) ----------
FROM build AS daemon
# The version: the build argument, or the file that the release writes (.config/qits/release-steps.yml).
ARG QITS_VERSION
RUN set -eu; \
    version="${QITS_VERSION:-$(cat version 2>/dev/null || echo dev)}"; \
    for arch in amd64 arm64; do \
      mkdir -p "/daemon/$arch/out"; \
      GOPROXY=off GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false \
        -ldflags "-s -w -X main.version=$version" \
        -o "/daemon/$arch/out/public-ingress" .; \
    done; \
    test "$("/daemon/$(go env GOHOSTARCH)/out/public-ingress" -version)" = "$version"

FROM scratch AS binary
COPY --from=daemon /daemon /

FROM scratch AS sbom
COPY .sbom/daemon/sbom.json /sbom.json
