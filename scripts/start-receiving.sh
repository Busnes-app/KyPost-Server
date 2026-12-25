#!/bin/sh
set -eu
umask 077

refuse() { echo "native receiver refused: $1" >&2; exit 1; }
[ "$(id -u)" != 0 ] || refuse 'run as the KyPost unprivileged user'
[ "$(uname -s):$(uname -m)" = 'Linux:x86_64' ] || refuse 'only the qualified Linux x86_64 engine is supported'
# An MX host of the hosted profile (docker-compose.mx.yml) holds no state: it forwards
# every check to the replicas, so it needs the receiver flag and multi mode only.
if [ -n "${KYPOST_RECEIVING_REMOTE:-}" ]; then
    { [ "${KYPOST_NATIVE_RECEIVER:-}" = true ] && [ "${KYPOST_TENANCY:-}" = multi ]; } \
        || refuse 'an MX host needs KYPOST_NATIVE_RECEIVER=true and KYPOST_TENANCY=multi'
else
    { [ "${KYPOST_NATIVE_RECEIVER:-}" = true ] && [ "${KYPOST_NATIVE_MAIL:-}" = true ] && [ "${KYPOST_NATIVE_RECEIVING:-}" = true ]; } \
        || refuse 'enable all three native receiver flags after domain setup and receiving init'
fi

binary=${KYPOST_RECEIVER_BINARY:-/opt/kypost/receiving/maddy}
{ [ -f "$binary" ] && [ ! -L "$binary" ] && [ -x "$binary" ] && [ ! -w "$binary" ]; } \
    || refuse 'mount the qualified executable read-only as a regular nonsymlink file'
# Hash and execute the same open file; trusted host writes to that inode remain
# operator authority. A read-only mount is required in the container profile.
# A hosted MX takes its engine hash from the release pins (KYPOST_MADDY_SHA256, shared MX
# design "Image pinning"); self-hosted installs accept the qualified Maddy 0.9.8 binary and,
# for transition across updates, the previously qualified 0.9.5 binary with a startup notice.
qualified=c4f9fe43caac9f193679f97f8763337ea17cb02748dba0ef22d955ebb9c3a242
qualified_legacy=6ea4b951f15b91fd81d98957e4d4bad7a0cec6d6e1d66b011c765cc9a14e05db
engine='the qualified Maddy 0.9.8 binary'
if [ -n "${KYPOST_RECEIVING_REMOTE:-}" ]; then
    case "${KYPOST_MADDY_SHA256:-}" in
        *[!0-9a-f]*|'') bad=1 ;;
        *) [ "${#KYPOST_MADDY_SHA256}" = 64 ] && bad= || bad=1 ;;
    esac
    [ -z "$bad" ] || refuse 'a hosted MX needs KYPOST_MADDY_SHA256, the pinned engine hash as 64 lowercase hex digits'
    qualified=$KYPOST_MADDY_SHA256
    engine='KYPOST_MADDY_SHA256'
else
    [ -z "${KYPOST_MADDY_SHA256:-}" ] || refuse 'KYPOST_MADDY_SHA256 applies only to a hosted MX; this install runs the qualified Maddy 0.9.8'
fi
exec 9< "$binary"
actual=$(sha256sum /proc/self/fd/9 | cut -d ' ' -f 1)
if [ "$actual" = "$qualified" ]; then
    :
elif [ -z "${KYPOST_RECEIVING_REMOTE:-}" ] && [ "$actual" = "$qualified_legacy" ]; then
    echo 'native receiver warning: running transitional Maddy 0.9.5 binary; download and switch KYPOST_MADDY_BINARY to the qualified Maddy 0.9.8 binary' >&2
else
    refuse "engine hash differs from $engine"
fi

# Configuration validation enforces existing private roots and live authority.
# Retain the previous complete configuration if preflight fails.
case "${CONFIG_DIR:-}" in /*) ;; *) refuse 'CONFIG_DIR must be absolute' ;; esac
receiver_config_tmp=$(mktemp "$CONFIG_DIR/receiving-config.XXXXXX")
trap 'rm -f "$receiver_config_tmp"' EXIT
trap 'exit 1' HUP INT TERM
render() {
    kypost-server receiving config "${KYPOST_RECEIVING_LISTEN:-0.0.0.0:2525}" \
        "${KYPOST_RECEIVING_HOSTNAME:-}" \
        "${KYPOST_RECEIVING_CERT:-/opt/kypost/receiving/tls/fullchain.pem}" \
        "${KYPOST_RECEIVING_KEY:-/opt/kypost/receiving/tls/privkey.pem}" > "$receiver_config_tmp"
}
render
mv "$receiver_config_tmp" "$CONFIG_DIR/receiving.conf"
trap - EXIT HUP INT TERM
# The hosted proxy may splice both directions, using up to six descriptors per session.
# shellcheck disable=SC3045 # the image's /bin/sh is dash, which supports -n
if [ -n "${KYPOST_RECEIVING_REMOTE:-}" ]; then
    if [ -n "${KYPOST_RECEIVING_FEEDBACK_LISTEN:-}" ]; then
        ulimit -n 2048
    else
        ulimit -n 1024
    fi
else
    ulimit -n 256
fi
# The transitional Maddy 0.9.5 binary's DefaultGODEBUG turns Go's X25519MLKEM768 hybrid off on
# STARTTLS (Maddy 0.9.8 enables it by default). Keep the override below so both binaries offer it;
# classical senders still connect.
# Append, so an operator GODEBUG (the strong-crypto overlay's fips140=on) still reaches the helpers.
export GODEBUG="${GODEBUG:+$GODEBUG,}tlsmlkem=1" # pqc-tls:allow: enables the hybrid, never disables it
[ -n "${KYPOST_RECEIVING_REMOTE:-}" ] || exec /proc/self/fd/9 --config "$CONFIG_DIR/receiving.conf" run

# MX host: re-fetch the replicas' domains every 5 minutes (60 ticks of 5 s) and restart
# Maddy only when the profile changed. A failed fetch keeps the running profile; Maddy
# exiting exits too, so the container restarts.
# Maddy discards its command checks' stderr; the helper's count-only event lines (DNS
# blocklist listings and lookup failures) go to this script's stderr, the container log.
export KYPOST_RECEIVING_EVENT_LOG="/proc/$$/fd/2"
# Refuses only a malformed KYPOST_DNSBL_RESOLVER; an off resolver, a list that does not
# answer or an unwritable event log are warnings, because the lists must never stop mail.
kypost-server receiving dnsbl-check 9<&- || refuse 'KYPOST_DNSBL_RESOLVER must be off or a loopback IP:port'
maddy=
proxy=
stop_children() {
    for child in "$maddy" "$proxy"; do
        if [ -n "$child" ]; then
            kill "$child" 2>/dev/null || true
            wait "$child" || true
        fi
    done
}
trap stop_children EXIT
trap 'exit 0' HUP INT TERM
if [ -n "${KYPOST_RECEIVING_FEEDBACK_LISTEN:-}" ]; then
    kypost-server receiving mx-proxy "${KYPOST_RECEIVING_LISTEN:-0.0.0.0:2525}" --feedback "$KYPOST_RECEIVING_FEEDBACK_LISTEN" 9<&- &
else
    kypost-server receiving mx-proxy "${KYPOST_RECEIVING_LISTEN:-0.0.0.0:2525}" 9<&- &
fi
proxy=$!
while :; do
    /proc/self/fd/9 --config "$CONFIG_DIR/receiving.conf" run &
    maddy=$!
    ticks=0
    while :; do
        sleep 5 &
        wait $! || true
        kill -0 "$proxy" 2>/dev/null || refuse 'MX proxy exited'
        kill -0 "$maddy" 2>/dev/null || { wait "$maddy" || true; refuse 'Maddy exited'; }
        ticks=$((ticks + 1))
        [ "$ticks" -ge 60 ] || continue
        ticks=0
        # Expired DNS blocklist verdicts (a fixed-size store; never fails the MX).
        kypost-server receiving dnsbl-sweep 9<&- || true
        receiver_config_tmp=$(mktemp "$CONFIG_DIR/receiving-config.XXXXXX")
        if render && ! cmp -s "$receiver_config_tmp" "$CONFIG_DIR/receiving.conf"; then
            mv "$receiver_config_tmp" "$CONFIG_DIR/receiving.conf"
            kill "$maddy"
            wait "$maddy" || true
            maddy=
            break
        fi
        rm -f "$receiver_config_tmp"
    done
done
