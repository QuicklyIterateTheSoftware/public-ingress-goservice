#!/bin/sh
# Reference POSIX sh bootstrap script for installing public-ingress on a
# public-endpoint machine during an open nodes-control invitation (nodes-156 /
# nodes-159 / qits-6004).
#
# Required environment variables (provided by the printed invitation one-liner):
#   QITS_PUBLIC_ENDPOINT_TOKEN  One-time enrollment secret
#   QITS_PUBLIC_ENDPOINT_FILES  Base URL on nodes-control (e.g. https://nodes.public.<domain>/join)
# Optional environment variables:
#   QITS_PUBLIC_ENDPOINT_KEY    Download key header (Qits-Key) when fetched from outside
#   QITS_PUBLIC_VERSION         Pinned public-ingress version (or embedded by nodes-control)
#   QITS_PUBLIC_SHA256_AMD64    Expected SHA-256 for linux-amd64
#   QITS_PUBLIC_SHA256_ARM64    Expected SHA-256 for linux-arm64
#   QITS_PUBLIC_MGMT_CA_PEM     Management client CA PEM
#   QITS_PUBLIC_MGMT_CA_SHA256  Optional expected SHA-256 of the management client CA PEM
#   QITS_PUBLIC_SIGNING_PUB     Ed25519 release-signing public key(s)
set -eu

VERSION="${QITS_PUBLIC_VERSION:-}"
SHA256_AMD64="${QITS_PUBLIC_SHA256_AMD64:-}"
SHA256_ARM64="${QITS_PUBLIC_SHA256_ARM64:-}"
MGMT_CA_PEM="${QITS_PUBLIC_MGMT_CA_PEM:-}"
MGMT_CA_SHA256="${QITS_PUBLIC_MGMT_CA_SHA256:-}"
RELEASE_SIGNING_PUB="${QITS_PUBLIC_SIGNING_PUB:-}"

if [ -z "${QITS_PUBLIC_ENDPOINT_TOKEN:-}" ]; then
    echo "error: QITS_PUBLIC_ENDPOINT_TOKEN is required" >&2
    exit 1
fi
if [ -z "${QITS_PUBLIC_ENDPOINT_FILES:-}" ]; then
    echo "error: QITS_PUBLIC_ENDPOINT_FILES is required" >&2
    exit 1
fi
if [ -z "$VERSION" ]; then
    echo "error: public-ingress version is required" >&2
    exit 1
fi
if [ -z "$MGMT_CA_PEM" ]; then
    echo "error: management client CA PEM is required" >&2
    exit 1
fi
if [ -z "$RELEASE_SIGNING_PUB" ]; then
    echo "error: release-signing public key is required" >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64|amd64)
        platform="linux-amd64"
        expected_sha="$SHA256_AMD64"
        ;;
    aarch64|arm64)
        platform="linux-arm64"
        expected_sha="$SHA256_ARM64"
        ;;
    *)
        echo "error: unsupported architecture $(uname -m)" >&2
        exit 1
        ;;
esac

if [ -z "$expected_sha" ]; then
    echo "error: expected SHA-256 for $platform is required" >&2
    exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

bin="$tmp/public-ingress"
sig="$tmp/public-ingress.sig"
ca_file="$tmp/mgmt-client-ca.pem"
pub_file="$tmp/release-signing.pub"

printf '%s\n' "$MGMT_CA_PEM" > "$ca_file"
printf '%s\n' "$RELEASE_SIGNING_PUB" > "$pub_file"

url="${QITS_PUBLIC_ENDPOINT_FILES%/}/public-ingress/${VERSION}/${platform}"

if [ -n "${QITS_PUBLIC_ENDPOINT_KEY:-}" ]; then
    curl --proto '=https' -fsSL -H "Qits-Key: ${QITS_PUBLIC_ENDPOINT_KEY}" "$url" -o "$bin"
else
    curl --proto '=https' -fsSL "$url" -o "$bin"
fi

printf '%s  %s\n' "$expected_sha" "$bin" | sha256sum -c -

sig_args=""
if [ -n "${QITS_PUBLIC_ENDPOINT_KEY:-}" ]; then
    if curl --proto '=https' -fsSL -H "Qits-Key: ${QITS_PUBLIC_ENDPOINT_KEY}" "${url}.sig" -o "$sig" 2>/dev/null; then
        sig_args="--sig $sig --version $VERSION"
    fi
else
    if curl --proto '=https' -fsSL "${url}.sig" -o "$sig" 2>/dev/null; then
        sig_args="--sig $sig --version $VERSION"
    fi
fi

chmod 0755 "$bin"

if [ -n "$MGMT_CA_SHA256" ]; then
    # shellcheck disable=SC2086
    exec "$bin" install \
        --mgmt-ca "$ca_file" \
        --ca-sha256 "$MGMT_CA_SHA256" \
        --signing-key-file "$pub_file" \
        $sig_args
else
    # shellcheck disable=SC2086
    exec "$bin" install \
        --mgmt-ca "$ca_file" \
        --signing-key-file "$pub_file" \
        $sig_args
fi
