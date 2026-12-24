#!/bin/sh
# NexaLink worker entrypoint. Runs as root with only NET_ADMIN, SETUID, SETGID and SETPCAP, and does three things:
#
#   1. maps the cloud metadata address 169.254.169.254:80 to the in-range metadata service (imds) inside this
#      container's own network namespace only, the way a cloud host maps it for its guests;
#   2. hands the service secrets to the server on file descriptor 3 (they never stay in any environment or file);
#   3. drops to the service user with no capabilities, an empty bounding set and no_new_privs, and execs tini and
#      the server with a scrubbed environment.
#
# Any failure stops the container before it serves a single request (fail closed).
set -eu

fail() { echo "netinit: $*" >&2; exit 1; }

: "${CORP_NET:?CORP_NET is required}"
IMDS_ADDRESS="${CORP_NET}.40"
RUN_UID="${RUN_UID:-10001}"
RUN_GID="${RUN_GID:-10001}"

# 1. The corpnet interface is the one holding an address in ${CORP_NET}.0/24.
dev="$(ip -o -4 addr show | awk -v p="${CORP_NET}." 'index($4, p) == 1 { print $2; exit }')"
[ -n "$dev" ] || fail "no interface on ${CORP_NET}.0/24"
ip route replace 169.254.169.254/32 dev "$dev" || fail "cannot add the metadata route"
iptables -t nat -C OUTPUT -d 169.254.169.254/32 -p tcp --dport 80 -j DNAT --to-destination "${IMDS_ADDRESS}:80" 2>/dev/null \
  || iptables -t nat -A OUTPUT -d 169.254.169.254/32 -p tcp --dport 80 -j DNAT --to-destination "${IMDS_ADDRESS}:80" \
  || fail "cannot add the metadata DNAT rule"

# 2. Secrets: NAME=value lines on fd 3. SERVICE_KEY is reduced to its SHA-256 here; the worker never holds the key.
secrets=""
for name in ${NEXALINK_SECRET_ENV:-}; do
  eval "value=\${$name:-}"
  [ -n "$value" ] || fail "secret $name is not set"
  if [ "$name" = "SERVICE_KEY" ]; then
    value="$(printf '%s' "$value" | sha256sum | cut -d' ' -f1)"
    name="SERVICE_KEY_SHA256"
  fi
  secrets="${secrets}${name}=${value}
"
done

# 3. The scrubbed environment: only the names in NEXALINK_PASS_ENV (configuration and deliberate path variables,
#    never a secret) survive. Values are plain words (addresses, names, paths).
keep=""
for name in ${NEXALINK_PASS_ENV:-}; do
  eval "value=\${$name:-}"
  keep="${keep} ${name}=${value}"
done

# setpriv drops uid, gid, groups, inheritable and bounding capabilities and sets no_new_privs, then execs tini.
# shellcheck disable=SC2086
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp TZ=UTC LANG=C.UTF-8 $keep \
  setpriv --reuid="$RUN_UID" --regid="$RUN_GID" --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs -- \
  tini -s -g -- "$@" 3<<EOF
${secrets}
EOF
