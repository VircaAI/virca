#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Installs a release from its archives the way the README.txt says and checks that it runs, on the
# platform itself (needs curl and python3):
#   - unpacks the vserv and vgent archives of <platform> into a new directory (the vserv archive also
#     carries vpilot, which bin/virca.sh starts with vserv);
#   - `version` names the program, version, platform and source line (VSERV_SOURCE_URL /
#     VSERV_SOURCE_REV, as for the build), vserv embeds the Web UI, and on macOS the ad-hoc code
#     signature is intact;
#   - first admin through the Web UI: bin/virca.sh starts vserv on two free loopback ports (never
#     7800, 7801 or 7802) and the first admin is created with the setup code vserv printed to
#     logs/vserv.out (a wrong code is refused);
#   - VPILOT: started with vserv on a free loopback port, VSERV reaches it over the pilot API
#     (/api/pilot/status answers ok) and pins the certificate a real TLS handshake on that port
#     returns (GET /api/vpilots);
#   - vgent connects over TLS and is accepted: the certificate a real TLS handshake on the VGENT port
#     returns is the one vserv announced and the one vgent pinned in vgent.conf;
#   - bin/virca.sh stops vgent and vserv: each process ends without being killed and its ports are
#     free; vserv then starts again on the same ports with its admin and its VPILOT pin kept;
#   - first admin from the command line: in a second, new vserv home `vserv admin create` makes the
#     admin before the first start, so vserv prints no setup code and the admin can sign in.
# The setup code and the passwords never reach the output.
#
#   packaging/smoke-install.sh DIR VERSION linux-amd64|linux-arm64|darwin-arm64
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
. "$ROOT/packaging/lib.sh"
[ $# -eq 3 ] || { echo "usage: packaging/smoke-install.sh DIR VERSION PLATFORM" >&2; exit 2; }
DIR="$(cd "$1" && pwd)"
VER="$2"
PLAT="$3"
case "$PLAT" in
  linux-amd64) OSARCH=linux/x86_64 ;;
  linux-arm64) OSARCH=linux/aarch64 ;;
  darwin-arm64) OSARCH=macos/aarch64 ;;
  *) echo "unknown platform: $PLAT (linux-amd64, linux-arm64 or darwin-arm64)" >&2; exit 2 ;;
esac
WORK="$(mktemp -d)"
CLI="$WORK/cli"
cleanup() {
  for h in "$WORK/vgent" "$WORK/vserv" "$CLI/vserv"; do
    [ ! -x "$h/bin/virca.sh" ] || "$h/bin/virca.sh" stop >/dev/null 2>&1 || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

redact() { sed 's/\(Setup code for the first admin:\).*/\1 <redacted>/'; }
fail() {
  echo "smoke-install: $*" >&2
  for f in "$WORK"/vserv/logs/vserv.out "$WORK"/vserv/logs/vpilot.out "$WORK"/vgent/logs/vgent.out \
    "$CLI"/vserv/logs/vserv.out "$CLI"/vserv/logs/vpilot.out; do
    [ ! -f "$f" ] || { echo "--- last lines of $f" >&2; tail -n 30 "$f" | redact >&2; }
  done
  exit 1
}
# free_port: a loopback TCP port nothing listens on, other than VIRCA's default ports.
free_port() {
  while :; do
    p="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
    case "$p" in 7800 | 7801 | 7802) ;; *) echo "$p"; return ;; esac
  done
}
# port_free <port>: nothing listens on the loopback port any more, so it can be bound again.
port_free() {
  python3 -c 'import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))' "$1" 2>/dev/null
}
# wait_until <seconds> <what> <command...>: runs the command every half second until it succeeds.
wait_until() {
  n=$(($1 * 2)); what="$2"; shift 2
  until "$@"; do
    n=$((n - 1))
    [ "$n" -gt 0 ] || fail "timed out waiting for $what"
    sleep 0.5
  done
}
# vserv_conf <home> <grpc port> <http port>: listen on loopback only, on these ports; sets PILOT_PORT.
vserv_conf() {
  # VPILOT in the same home: a free loopback port, VSERV's MCP on its HTTP port, its own secret.
  PILOT_PORT="$(free_port)"
  while [ "$PILOT_PORT" = "$2" ] || [ "$PILOT_PORT" = "$3" ]; do PILOT_PORT="$(free_port)"; done
  mkdir -p "$1/conf"
  printf '%s\n' "listen=127.0.0.1:$PILOT_PORT" "vserv.mcp.url=http://127.0.0.1:$3/mcp" "pilot.secret=$(password)$(password)" \
    > "$1/conf/vpilot.conf"
  mkdir -p "$1/conf"
  printf '%s\n' server.host=127.0.0.1 "server.port=$2" http.host=127.0.0.1 "http.port=$3" > "$1/conf/vserv.conf"
}
healthy() { [ "$(curl -fsS "$1/api/health" 2>/dev/null)" = ok ]; }
# post <url> <user> <password> [code]: POST /api/setup with a code, else /api/login, with the JSON
# body on stdin so no secret is in a command line; prints the HTTP status.
post() {
  if [ $# -eq 4 ]; then
    printf '{"username":"%s","password":"%s","code":"%s"}' "$2" "$3" "$4" |
      curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @- "$1/api/setup"
  else
    printf '{"username":"%s","password":"%s"}' "$2" "$3" |
      curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @- "$1/api/login"
  fi
}
# stop_cleanly <home> <prog> [port...]: bin/virca.sh stop ends the program within its grace period
# (no KILL), the process is gone, status says it is not running and the ports can be bound again.
stop_cleanly() {
  pid="$(cat "$1/var/$2.pid" 2>/dev/null || true)"
  case "$pid" in '' | *[!0-9]*) fail "$1/var/$2.pid holds no PID" ;; esac
  # The vserv home has two programs: stop the one asked for by name.
  which=""
  [ ! -x "$1/bin/vpilot" ] || which="$2"
  # shellcheck disable=SC2086 # $which is empty or one program name
  out="$("$1/bin/virca.sh" stop $which 2>&1)" || fail "bin/virca.sh stop failed for $2: $out"
  [ "$out" = "$2 stopped (PID $pid)" ] || fail "$2 did not stop on its own: $out"
  ! kill -0 "$pid" 2>/dev/null || fail "$2 (PID $pid) still exists after bin/virca.sh stop"
  # shellcheck disable=SC2086
  ! "$1/bin/virca.sh" status $which >/dev/null 2>&1 || fail "$2 still runs after bin/virca.sh stop"
  home="$1"; prog="$2"; shift 2
  for port in "$@"; do wait_until 10 "$prog to release port $port" port_free "$port"; done
  [ ! -f "$home/var/$prog.pid" ] || fail "bin/virca.sh stop left $home/var/$prog.pid"
}
# admin_get <url> <user> <password> <path>: signs in and prints the body of GET <path>; prints nothing
# and fails unless both requests succeed. The session cookie is removed either way.
admin_get() {
  jar="$(mktemp "$WORK/cookies.XXXXXX")" || return 1
  rc=0
  body="$(printf '{"username":"%s","password":"%s"}' "$2" "$3" |
    curl -fsS --max-time 10 -o /dev/null -c "$jar" -H 'Content-Type: application/json' --data-binary @- "$1/api/login" &&
    curl -fsS --max-time 10 -b "$jar" "$1$4")" || rc=$?
  rm -f "$jar"
  [ "$rc" -eq 0 ] || return "$rc"
  printf '%s\n' "$body"
}
# pilot_ok <url> <user> <password>: VSERV reaches its VPILOT over the pilot API (signed in as admin).
pilot_ok() {
  body="$(admin_get "$1" "$2" "$3" /api/pilot/status)" || return 1
  printf '%s' "$body" | grep -q '"ok":true'
}
# local_pin <url> <user> <password>: prints the certificate fingerprint VSERV pinned for VPILOT
# "local" (GET /api/vpilots); fails unless that VPILOT is enabled, reachable and pinned.
local_pin() {
  body="$(admin_get "$1" "$2" "$3" /api/vpilots)" || return 1
  printf '%s' "$body" | python3 -c 'import json, re, sys
v = next(v for v in json.load(sys.stdin)["vpilots"] if v["name"] == "local")
if not (v["enabled"] and v["status"]["ok"] and re.fullmatch("[0-9a-f]{64}", v["fingerprint"])):
    sys.exit("VPILOT local: " + json.dumps(v))
print(v["fingerprint"])'
}
# tls_handshake <port>: "<certificate sha256> <TLS version>" from a real handshake on loopback.
tls_handshake() {
  python3 -c 'import hashlib, socket, ssl, sys
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["h2"])
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10) as raw:
    with ctx.wrap_socket(raw) as tls:
        print(hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest(), tls.version())' "$1"
}
password() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }

SOURCE_LINE="$(release_source_line)"
for prog in vserv vgent; do
  tar -xzf "$DIR/virca-$prog-$VER-$PLAT.tar.gz" -C "$WORK"
  [ -x "$WORK/$prog/bin/$prog" ] && [ -x "$WORK/$prog/bin/virca.sh" ] || fail "$prog archive lacks executable bin/$prog and bin/virca.sh"
  out="$("$WORK/$prog/bin/$prog" version)" || fail "$prog version failed"
  [ "$(printf '%s\n' "$out" | sed -n 1p)" = "$prog $VER ($OSARCH)" ] || fail "$prog version says '$(printf '%s\n' "$out" | sed -n 1p)', not '$prog $VER ($OSARCH)'"
  printf '%s\n' "$out" | grep -qxF "$SOURCE_LINE" || fail "$prog version lacks '$SOURCE_LINE'"
  [ "$prog" != vserv ] || printf '%s\n' "$out" | grep -qx 'web-ui: embedded' || fail "vserv does not embed the Web UI"
  # Unsigned by Apple for now, but the linker's ad-hoc signature must survive packaging.
  [ "$PLAT" != darwin-arm64 ] || codesign --verify --strict "$WORK/$prog/bin/$prog" || fail "$prog lost its ad-hoc code signature"
  echo "ok  $prog version: $prog $VER ($OSARCH), $SOURCE_LINE"
done
[ -x "$WORK/vserv/bin/vpilot" ] || fail "the vserv archive lacks an executable bin/vpilot"
out="$("$WORK/vserv/bin/vpilot" version)" || fail "vpilot version failed"
[ "$(printf '%s\n' "$out" | sed -n 1p)" = "vpilot $VER ($OSARCH)" ] || fail "vpilot version says '$(printf '%s\n' "$out" | sed -n 1p)'"
[ "$PLAT" != darwin-arm64 ] || codesign --verify --strict "$WORK/vserv/bin/vpilot" || fail "vpilot lost its ad-hoc code signature"
echo "ok  vpilot in the vserv archive: vpilot $VER ($OSARCH)"

# 1. The first admin through the Web UI, with the setup code.
GRPC_PORT="$(free_port)"
HTTP_PORT="$(free_port)"
while [ "$HTTP_PORT" = "$GRPC_PORT" ]; do HTTP_PORT="$(free_port)"; done
vserv_conf "$WORK/vserv" "$GRPC_PORT" "$HTTP_PORT"
URL="http://127.0.0.1:$HTTP_PORT"
OUTFILE="$WORK/vserv/logs/vserv.out"

out="$("$WORK/vserv/bin/virca.sh" start 2>&1)" || { printf '%s\n' "$out" | redact >&2; fail "bin/virca.sh start failed for vserv"; }
wait_until 60 "vserv on $URL" healthy "$URL"
code_printed() { grep -q '^No accounts yet\. Setup code for the first admin: [0-9a-f][0-9a-f]*$' "$OUTFILE"; }
wait_until 30 "the setup code in logs/vserv.out" code_printed
curl -fsS "$URL/api/setup" | grep -q '"needs_setup":true' || fail "GET /api/setup does not ask for the first admin"
echo "ok  vserv started by bin/virca.sh on 127.0.0.1:$HTTP_PORT (Web UI) and 127.0.0.1:$GRPC_PORT (VGENT), setup code in logs/vserv.out"

CODE="$(sed -n 's/^No accounts yet\. Setup code for the first admin: \([0-9a-f]*\)$/\1/p' "$OUTFILE" | tail -n 1)"
PASSWORD="$(password)"
[ "$(post "$URL" smoke-admin "$PASSWORD" 0)" = 403 ] || fail "POST /api/setup with a wrong setup code was not refused with 403"
[ "$(post "$URL" smoke-admin "$PASSWORD" "$CODE")" = 201 ] || fail "POST /api/setup with the printed setup code did not create the first admin"
curl -fsS "$URL/api/setup" | grep -q '"needs_setup":false' || fail "GET /api/setup still asks for the first admin"
echo "ok  first admin created with the setup code from logs/vserv.out (a wrong code is refused)"
wait_until 30 "VSERV to reach its VPILOT" pilot_ok "$URL" smoke-admin "$PASSWORD"
pin="$(local_pin "$URL" smoke-admin "$PASSWORD")" || fail "VSERV did not pin VPILOT's certificate"
handshake="$(tls_handshake "$PILOT_PORT")" || fail "no TLS handshake on the VPILOT port 127.0.0.1:$PILOT_PORT"
[ "${handshake%% *}" = "$pin" ] || fail "the VPILOT port presents certificate ${handshake%% *}, VSERV pinned $pin"
grep -q "pinned the VPILOT certificate.*fingerprint=$pin" "$OUTFILE" || fail "vserv did not log that it pinned $pin"
echo "ok  VPILOT started with vserv; VSERV reaches it over the pilot API and pinned its certificate sha256 $pin"

# 2. vgent over TLS: the handshake's certificate is the one vserv announced and vgent pinned.
"$WORK/vgent/bin/virca.sh" start --vserv "127.0.0.1:$GRPC_PORT" >/dev/null 2>&1 || fail "bin/virca.sh start failed for vgent"
accepted() { grep 'registration' "$WORK/vgent/logs/vgent.out" 2>/dev/null | grep -q 'accepted'; }
wait_until 60 "vgent to be accepted by vserv" accepted
grep 'connected to vserv' "$WORK/vgent/logs/vgent.out" | grep -q 'tls=true' || fail "vgent did not report a TLS connection to vserv"
announced="$(sed -n 's/^.*TLS sha256 *\([0-9a-f]\{64\}\).*$/\1/p' "$OUTFILE" | tail -n 1)"
pinned="$(sed -n 's/^server\.tls\.fingerprint[[:space:]]*=[[:space:]]*\([0-9a-f]\{64\}\)[[:space:]]*$/\1/p' "$WORK/vgent/vgent.conf")"
handshake="$(tls_handshake "$GRPC_PORT")" || fail "no TLS handshake on the VGENT port 127.0.0.1:$GRPC_PORT"
[ -n "$announced" ] || fail "vserv did not announce its TLS sha256 in logs/vserv.out"
[ "${handshake%% *}" = "$announced" ] || fail "the VGENT port presents certificate ${handshake%% *}, vserv announced $announced"
[ "$pinned" = "$announced" ] || fail "vgent pinned '$pinned' in vgent.conf, vserv announced $announced"
echo "ok  vgent connected over TLS and was accepted; ${handshake#* } handshake certificate sha256 $announced = announced = pinned"

# 3. Clean stop, then vserv again on the same ports with its admin.
stop_cleanly "$WORK/vgent" vgent
stop_cleanly "$WORK/vserv" vserv "$GRPC_PORT" "$HTTP_PORT"
stop_cleanly "$WORK/vserv" vpilot
! healthy "$URL" || fail "vserv still answers on $URL after stop"
echo "ok  bin/virca.sh stopped vgent and vserv: processes ended without KILL, ports $GRPC_PORT and $HTTP_PORT free"
codes="$(grep -c 'Setup code for the first admin' "$OUTFILE" || true)"
pins="$(grep -c 'pinned the VPILOT certificate' "$OUTFILE" || true)"
out="$("$WORK/vserv/bin/virca.sh" start 2>&1)" || { printf '%s\n' "$out" | redact >&2; fail "bin/virca.sh start failed for vserv the second time"; }
wait_until 60 "vserv again on $URL" healthy "$URL"
curl -fsS "$URL/api/setup" | grep -q '"needs_setup":false' || fail "vserv lost its admin across the stop"
[ "$(post "$URL" smoke-admin "$PASSWORD")" = 200 ] || fail "the first admin cannot sign in after the restart"
[ "$(grep -c 'Setup code for the first admin' "$OUTFILE" || true)" = "$codes" ] || fail "vserv printed a new setup code although an admin exists"
same_pin() { [ "$(local_pin "$URL" smoke-admin "$PASSWORD" 2>/dev/null)" = "$pin" ]; }
wait_until 30 "VSERV to reach its VPILOT again with the pinned certificate $pin" same_pin
# A lost pin would be taken again from the same certificate, so also require that none was logged.
[ "$(grep -c 'pinned the VPILOT certificate' "$OUTFILE" || true)" = "$pins" ] || fail "vserv pinned VPILOT's certificate again: the pin was not kept across the restart"
stop_cleanly "$WORK/vserv" vserv "$GRPC_PORT" "$HTTP_PORT"
stop_cleanly "$WORK/vserv" vpilot
echo "ok  vserv started again on the same ports with its admin (signed in) and VPILOT pin, then stopped cleanly"

# 4. The first admin from the command line, before the first start of a new vserv home.
mkdir "$CLI"
tar -xzf "$DIR/virca-vserv-$VER-$PLAT.tar.gz" -C "$CLI"
CLI_GRPC="$(free_port)"
CLI_HTTP="$(free_port)"
while [ "$CLI_HTTP" = "$CLI_GRPC" ]; do CLI_HTTP="$(free_port)"; done
vserv_conf "$CLI/vserv" "$CLI_GRPC" "$CLI_HTTP"
CLI_URL="http://127.0.0.1:$CLI_HTTP"
CLI_PASSWORD="$(password)"
# The home is bin/.., as for a user running vserv/bin/vserv; the password comes on stdin.
out="$(printf '%s\n' "$CLI_PASSWORD" | env -u VSERV_HOME "$CLI/vserv/bin/vserv" admin create --user smoke-cli 2>&1)" ||
  fail "vserv admin create failed: $out"
[ "$out" = "created smoke-cli (admin)" ] || fail "vserv admin create said: $out"
out="$("$CLI/vserv/bin/virca.sh" start 2>&1)" || { printf '%s\n' "$out" | redact >&2; fail "bin/virca.sh start failed for the second vserv"; }
wait_until 60 "the second vserv on $CLI_URL" healthy "$CLI_URL"
curl -fsS "$CLI_URL/api/setup" | grep -q '"needs_setup":false' || fail "GET /api/setup asks for a first admin although the CLI created one"
! grep -q 'Setup code' "$CLI/vserv/logs/vserv.out" || fail "vserv printed a setup code although the CLI created an admin"
[ "$(post "$CLI_URL" smoke-cli "$(password)")" = 401 ] || fail "a wrong password for the CLI admin was not refused with 401"
[ "$(post "$CLI_URL" smoke-cli "$CLI_PASSWORD")" = 200 ] || fail "the admin made by vserv admin create cannot sign in"
stop_cleanly "$CLI/vserv" vserv "$CLI_GRPC" "$CLI_HTTP"
stop_cleanly "$CLI/vserv" vpilot
echo "ok  first admin from 'vserv admin create' before the first start: no setup code, signs in; stopped cleanly"
echo "smoke-install: $PLAT $VER passed"
