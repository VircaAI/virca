#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Starts and stops this package's program (vserv, vgent or vpilot) in the background with nohup, as the
# user who runs this script. No root, no service manager: the unpacked directory is the program's
# home and nothing is written outside it. To start at boot or restart after a crash, register the
# program with systemd or launchd yourself (doc/INSTALL.md shows how).
#
#   bin/virca.sh start [--vserv ADDR] [--conf FILE]   start in the background
#                                       --vserv: VSERV address for vgent
#                                       --conf: config file (default conf/vserv.conf or vgent.conf)
#   bin/virca.sh stop                    stop it (TERM, then KILL after 15 s)
#   bin/virca.sh restart [--vserv ADDR] [--conf FILE]
#   bin/virca.sh status                  running or not, PID, log files
#   In the vserv package (vserv and vpilot in one home), start/stop/restart/status take a program:
#   bin/virca.sh start|stop|restart|status [vserv|vpilot|all]   default all: VPILOT starts first
#   (VSERV reads its address and secret from conf/vpilot.conf) and stops last.
#   bin/virca.sh setup [--conf FILE] [options]  set up vserv: ports, folders, how it runs, first admin
#                                       (asks in a terminal; bin/vserv setup --help lists the options)
#
# Files it uses in the home directory:
#   var/<prog>.pid    PID of the running program
#   var/<prog>.conf-file   the --conf given last, used by later starts and restarts
#   <log.dir>/<prog>.out   stdout/stderr, next to the program's own log (log.dir in the config, default logs/)
set -eu

HOME_DIR="$(cd "$(dirname "$0")/.." && pwd)"

# The vserv package carries two programs, vserv and vpilot. A target after the command picks one:
#   bin/virca.sh start|stop|restart|status [vserv|vpilot|all]   (default: all)
if [ $# -ge 2 ]; then
  case "$2" in
    vserv|vpilot|all)
      t_cmd="$1"; t_target="$2"; shift 2; set -- "$t_cmd" "$@"
      case "$t_cmd" in start|stop|restart|status) ;; *) echo "a program name goes with start, stop, restart or status" >&2; exit 2 ;; esac
      if [ ! -x "$HOME_DIR/bin/vserv" ]; then echo "this home has no vserv and vpilot to choose from" >&2; exit 2; fi
      case "$t_target" in
        vpilot)
          [ -x "$HOME_DIR/bin/vpilot" ] || { echo "no bin/vpilot in this home" >&2; exit 1; }
          VIRCA_PROG=vpilot exec "$HOME_DIR/bin/virca.sh" "$@" ;;
        vserv) VIRCA_ONLY=1 ;;
      esac ;;
  esac
fi
# VIRCA_PROG picks one program of a home that has several (the vserv package also carries vpilot).
if [ -n "${VIRCA_PROG:-}" ] && [ -x "$HOME_DIR/bin/$VIRCA_PROG" ]; then
  PROG="$VIRCA_PROG"; ROLE="$(echo "$PROG" | tr '[:lower:]' '[:upper:]')"
elif [ -x "$HOME_DIR/bin/vserv" ]; then PROG=vserv; ROLE=VSERV
elif [ -x "$HOME_DIR/bin/vgent" ]; then PROG=vgent; ROLE=VGENT
elif [ -x "$HOME_DIR/bin/vpilot" ]; then PROG=vpilot; ROLE=VPILOT
else echo "no vserv, vgent or vpilot next to this script in bin/" >&2; exit 1; fi
EXE="$HOME_DIR/bin/$PROG"
PIDFILE="$HOME_DIR/var/$PROG.pid"

usage() { echo "usage: bin/virca.sh start [vserv|vpilot|all] [--vserv ADDR] [--conf FILE] | stop [vserv|vpilot|all] | restart [vserv|vpilot|all] [--vserv ADDR] [--conf FILE] | status [vserv|vpilot|all] | setup [--conf FILE] [options]" >&2; exit 2; }
[ $# -ge 1 ] || usage
CMD="$1"; shift
VSERV_ADDR=""
CONF_ARG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --vserv)
      [ $# -ge 2 ] || { echo "missing value for --vserv" >&2; exit 2; }
      VSERV_ADDR="$2"; shift 2 ;;
    --conf)
      [ $# -ge 2 ] || { echo "missing value for --conf" >&2; exit 2; }
      CONF_ARG="$2"; shift 2 ;;
    *)
      # setup passes its own options on to vserv setup.
      [ "$CMD" = setup ] || { echo "unknown option: $1" >&2; usage; }
      break ;;
  esac
done
if [ -n "$VSERV_ADDR" ] && [ "$PROG" != vgent ]; then echo "--vserv is for vgent" >&2; exit 2; fi

# The config file: --conf (remembered for later starts), the remembered one, or the default.
CONF_SAVED="$HOME_DIR/var/$PROG.conf-file"
if [ -n "$CONF_ARG" ]; then
  case "$CONF_ARG" in /*) CONF_FILE="$CONF_ARG" ;; *) CONF_FILE="$(pwd)/$CONF_ARG" ;; esac
elif [ -s "$CONF_SAVED" ]; then
  CONF_FILE="$(cat "$CONF_SAVED")"
elif [ "$PROG" = vserv ]; then
  CONF_FILE="$HOME_DIR/conf/vserv.conf"
elif [ "$PROG" = vpilot ]; then
  CONF_FILE="$HOME_DIR/conf/vpilot.conf"
else
  CONF_FILE="$HOME_DIR/vgent.conf"
fi

# PID of our running program, or empty. The PID must still belong to this home's binary, so a
# stale file whose PID was reused by another process is ignored.
running_pid() {
  [ -f "$PIDFILE" ] || return 0
  pid="$(cat "$PIDFILE" 2>/dev/null || true)"
  case "$pid" in ''|*[!0-9]*) return 0 ;; esac
  kill -0 "$pid" 2>/dev/null || return 0
  proc_args "$pid" | grep -qF "$EXE" && echo "$pid"
  return 0
}

# Command line of a PID: /proc on Linux (minimal images often lack ps), ps elsewhere.
proc_args() {
  if [ -r "/proc/$1/cmdline" ]; then tr '\000' ' ' < "/proc/$1/cmdline"; echo
  else ps -p "$1" -o args= 2>/dev/null; fi
}

proc_user() {
  if [ -d "/proc/$1" ]; then ls -ld "/proc/$1" | awk '{print $3}'
  else ps -p "$1" -o user= 2>/dev/null | tr -d ' '; fi
}

# conf_get <key> <default>: a value from this program's conf file (key=value lines).
conf_get() {
  v="$(sed -n "s/^$1 *= *//p" "$CONF_FILE" 2>/dev/null | tail -1 | tr -d '\r')"
  echo "${v:-$2}"
}

# The log directory from the config (log.dir): relative to the home, ~/ for the user's home.
LOG_DIR="$(conf_get log.dir ./logs)"
case "$LOG_DIR" in
  /*) ;;
  "~/"*) LOG_DIR="$HOME/${LOG_DIR#\~/}" ;;
  *) LOG_DIR="$HOME_DIR/${LOG_DIR#./}" ;;
esac
# A trailing / or /. would make the link checks below look through a linked folder: drop them
# (/ itself stays /).
while :; do
  case "$LOG_DIR" in
    /) break ;;
    */) LOG_DIR="${LOG_DIR%/}" ;;
    */.) LOG_DIR="${LOG_DIR%/.}" ;;
    *) break ;;
  esac
done
LOG_DIR="${LOG_DIR:-/}"
OUTFILE="$LOG_DIR/$PROG.out"

# The output file holds vserv's one-time setup code until the first admin exists, so only this
# user may read it. The log folder must be a real folder of this user that nobody else can write,
# so no one can swap the file between these checks and its use; a new folder is made 0700. The
# file must be a regular file of this user, never a link, FIFO or another user's file. A file
# others could read is replaced by a private copy, so a reader that opened it earlier sees nothing
# new. Fails, saying why, when it cannot make the file private.
private_outfile() {
  if [ ! -e "$LOG_DIR" ] && [ ! -L "$LOG_DIR" ]; then
    (umask 077 && mkdir -p "$LOG_DIR") || return 1
  fi
  if [ -L "$LOG_DIR" ] || [ ! -d "$LOG_DIR" ] || [ ! -O "$LOG_DIR" ]; then
    echo "$LOG_DIR (log.dir) must be a folder owned by $(id -un), not a link" >&2
    return 1
  fi
  chmod go-w "$LOG_DIR" || return 1
  if [ -L "$OUTFILE" ] || { [ -e "$OUTFILE" ] && { [ ! -f "$OUTFILE" ] || [ ! -O "$OUTFILE" ]; }; }; then
    echo "$OUTFILE must be a regular file owned by $(id -un), not a link: move it away and start again" >&2
    return 1
  fi
  if [ ! -e "$OUTFILE" ]; then
    (umask 077 && set -C && : >"$OUTFILE") || return 1
  elif [ "$(ls -ln "$OUTFILE" | cut -c1-10)" != "-rw-------" ]; then
    tmp="$(umask 077 && mktemp "$LOG_DIR/.$PROG.out.XXXXXX")" || return 1
    if ! { cat "$OUTFILE" >>"$tmp" && mv -f "$tmp" "$OUTFILE"; }; then
      rm -f "$tmp"
      return 1
    fi
  fi
}

# Opens the output file on descriptor 3 for the program, and checks through that descriptor that
# what was opened is this user's private regular file (where /dev/fd exists).
open_outfile() {
  exec 3>>"$OUTFILE"
  fd="$(ls -lnL /dev/fd/3 2>/dev/null || true)"
  [ -n "$fd" ] || return 0
  # Type and group/other bits only: some macOS versions show the descriptor's open mode (--w-------)
  # instead of the file's owner bits.
  if [ "$(echo "$fd" | cut -c1)" != "-" ] || [ "$(echo "$fd" | cut -c5-10)" != "------" ] ||
    [ "$(echo "$fd" | awk '{print $3}')" != "$(id -u)" ]; then
    exec 3>&-
    echo "$OUTFILE changed while it was opened; not starting" >&2
    return 1
  fi
}

# The last lines of the output file, with any setup code line hidden: the code stays in the file.
outfile_tail() {
  tail -n 20 "$OUTFILE" 2>/dev/null \
    | sed -e 's/.*[Ss][Ee][Tt][Uu][Pp][ _-]*[Cc][Oo][Dd][Ee].*/[setup code line hidden; it is in the file]/' -e 's/^/  /'
}

# Where vserv prints the setup code: its output file, or the journal under systemd.
setup_code_hint() {
  case "$RUN_MODE" in
    systemd) echo "sudo journalctl -u vserv | grep 'Setup code'" ;;
    systemd-user) echo "journalctl --user -u vserv | grep 'Setup code'" ;;
    *) echo "grep 'Setup code' $OUTFILE" ;;
  esac
}

# How the program runs (run.mode, set by setup): nohup here, or a service manager.
RUN_MODE="$(conf_get run.mode nohup)"
LABEL="ai.virca.$PROG"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

# svc <start|stop|status>: the same through launchd or systemd.
svc() {
  case "$RUN_MODE" in
    launchd)
      dom="gui/$(id -u)"
      case "$1" in
        start)
          [ -f "$PLIST" ] || { echo "$PLIST is missing: run bin/virca.sh setup" >&2; exit 1; }
          if launchctl print "$dom/$LABEL" >/dev/null 2>&1; then launchctl kickstart "$dom/$LABEL"
          else launchctl bootstrap "$dom" "$PLIST"; fi ;;
        stop) launchctl bootout "$dom/$LABEL" 2>/dev/null || echo "$PROG is not loaded in launchd" ;;
        status) launchctl print "$dom/$LABEL" 2>/dev/null | grep -E '^	(state|pid|last exit code) =' | sed 's/^	/  /' || echo "$PROG is not loaded in launchd" ;;
      esac ;;
    systemd-user) systemctl --user "$1" "$PROG" ;;
    systemd)
      if [ "$1" = status ] || [ "$(id -u)" = 0 ]; then systemctl "$1" "$PROG"; else sudo systemctl "$1" "$PROG"; fi ;;
    *) echo "unknown run.mode $RUN_MODE in $CONF_FILE (nohup, launchd, systemd-user, systemd)" >&2; exit 1 ;;
  esac
}

banner() {
  if [ -t 1 ]; then
    E=$(printf '\033'); R="$E[0m"; B="$E[1m"
    C1="$E[1;36m"; C2="$E[34m"; C3="$E[32m"; C4="$E[33m"; C5="$E[35m"; W="$E[37m"
  else
    R=""; B=""; C1=""; C2=""; C3=""; C4=""; C5=""; W=""
  fi
  # Same wordmark as vserv and vgent print at startup (virca-proto about::BANNER_ART).
  cat <<BANNER
${C1} __     __ ___  ____    ____    _    ${R}
${C2} \\ \\   / /|_ _||  _ \\  / ___|  / \\${R} ${B}$ROLE${R}
${C3}  \\ \\ / /  | | | |_) || |     / _ \\  ${R}
${C4}   \\ V /   | | |  _ < | |___ / ___ \\ ${R}
${C5}    \\_/   |___||_| \\_\\ \\____/_/   \\_\\${R}
${B}${C1}AI${R} creates, ${B}${C3}humans${R} approve, ${B}${C4}VIRCA${R} executes
${W}Copyright (c) 2026 ${B}${C5}Whatap Global Inc.${R}
${W}License: AGPL-3.0-only, or a commercial license from Whatap Global Inc.${R}
${W}https://virca.ai${R}
BANNER
}

do_start() {
  if [ "$RUN_MODE" != nohup ]; then
    if [ "$RUN_MODE" = launchd ]; then private_outfile || exit 1; else mkdir -p "$LOG_DIR"; fi
    svc start
    echo "$ROLE ($PROG) started through $RUN_MODE"
    echo "  Config    $CONF_FILE"
    [ "$PROG" != vserv ] || echo "  Admin     the first one needs the setup code (the last one is current): $(setup_code_hint)"
    echo "  Control   bin/virca.sh status | stop | restart"
    return 0
  fi
  pid="$(running_pid)"
  if [ -n "$pid" ]; then
    echo "$PROG already running, PID $pid (bin/virca.sh restart to restart)"
    [ -z "$VSERV_ADDR" ] || echo "  --vserv not applied: use restart --vserv $VSERV_ADDR"
    return 0
  fi
  banner
  mkdir -p "$HOME_DIR/var"
  private_outfile || exit 1
  # vgent saves -s to vgent.conf, so the address is needed only on the first start or to change it.
  # Without one on the first start, the server is assumed to be on this host.
  if [ "$PROG" = vgent ] && [ -z "$VSERV_ADDR" ] && [ -z "$(conf_get server.address '')" ]; then
    VSERV_ADDR="127.0.0.1:7800"
  fi
  [ -z "$CONF_ARG" ] || echo "$CONF_FILE" > "$CONF_SAVED"
  set -- "$EXE" -c "$CONF_FILE"
  [ -n "$VSERV_ADDR" ] && set -- "$@" -s "$VSERV_ADDR"
  cd "$HOME_DIR"
  open_outfile || exit 1
  if [ "$PROG" = vserv ]; then
    VSERV_HOME="$HOME_DIR" nohup "$@" >&3 2>&1 3>&- </dev/null &
  elif [ "$PROG" = vpilot ]; then
    VPILOT_HOME="$HOME_DIR" nohup "$@" >&3 2>&1 3>&- </dev/null &
  else
    VGENT_HOME="$HOME_DIR" nohup "$@" >&3 2>&1 3>&- </dev/null &
  fi
  echo $! > "$PIDFILE"
  exec 3>&-
  sleep 1
  pid="$(running_pid)"
  echo ""
  if [ -z "$pid" ]; then
    rm -f "$PIDFILE"
    echo "$ROLE ($PROG) did not start. Last lines of $OUTFILE:"
    outfile_tail
    exit 1
  fi
  echo "$ROLE ($PROG) started, PID $pid, as $(id -un)"
  echo "  Home      $HOME_DIR  (program, data, logs)"
  echo "  Config    $CONF_FILE"
  if [ "$PROG" = vserv ]; then
    echo "  Web UI    http://$(conf_get http.host 127.0.0.1):$(conf_get http.port 7801)"
    echo "  Admin     the first one needs the setup code (the last one is current): $(setup_code_hint)"
    echo "  VGENT     hosts connect to port $(conf_get server.port 7800)"
    boot_hint="bin/virca.sh setup can register launchd or systemd"
  elif [ "$PROG" = vpilot ]; then
    echo "  Pilot API $(conf_get listen 127.0.0.1:7802)  (VSERV sends AI work here)"
    echo "  VSERV MCP $(conf_get vserv.mcp.url http://127.0.0.1:7801/mcp)"
    if [ -x "$HOME_DIR/bin/vserv" ]; then
      echo "  Secret    VSERV in this home registers this VPILOT (pilot.secret from $CONF_FILE) as VPILOT local on first start"
    else
      echo "  Secret    pilot.secret in $CONF_FILE; register this VPILOT in VSERV under Settings -> VPILOT instances"
    fi
    boot_hint="see doc/INSTALL.md to register launchd or systemd"
  else
    addr="$VSERV_ADDR"
    [ -n "$addr" ] || addr="$(conf_get server.address 127.0.0.1:7800)"
    echo "  Server    $addr  (appears in the Web UI: Hosts)"
    echo "  Rights    functions run as $(id -un)"
    boot_hint="see doc/INSTALL.md to register launchd or systemd"
  fi
  echo "  Control   bin/virca.sh status | stop | restart"
  echo "  At boot   not started (run.mode=nohup); $boot_hint"
}

do_stop() {
  if [ "$RUN_MODE" != nohup ]; then svc stop; return 0; fi
  pid="$(running_pid)"
  if [ -z "$pid" ]; then
    rm -f "$PIDFILE"
    echo "$PROG not running"
    return 0
  fi
  kill "$pid" 2>/dev/null || true
  i=0
  while kill -0 "$pid" 2>/dev/null && [ $i -lt 30 ]; do sleep 0.5; i=$((i + 1)); done
  if kill -0 "$pid" 2>/dev/null; then
    kill -9 "$pid" 2>/dev/null || true
    echo "$PROG did not stop in 15 s; killed PID $pid"
  else
    echo "$PROG stopped (PID $pid)"
  fi
  rm -f "$PIDFILE"
}

do_status() {
  if [ "$RUN_MODE" != nohup ]; then
    echo "  Run mode  $RUN_MODE"
    svc status
    echo "  Output    $OUTFILE"
    return 0
  fi
  pid="$(running_pid)"
  if [ -n "$pid" ]; then
    echo "$PROG running, PID $pid ($(proc_user "$pid"))"
  else
    echo "$PROG not running (bin/virca.sh start)"
  fi
  echo "  Home      $HOME_DIR"
  echo "  Output    $OUTFILE"
  latest="$(ls -t "$LOG_DIR/$PROG.log"* 2>/dev/null | head -1 || true)"
  [ -z "$latest" ] || echo "  Log       $latest"
  [ -n "$pid" ]
}

# setup: vserv setup with this config file; the rest of the line is its options.
do_setup() {
  [ "$PROG" = vserv ] || { echo "setup is for vserv" >&2; exit 2; }
  [ -z "$CONF_ARG" ] || { mkdir -p "$HOME_DIR/var"; echo "$CONF_FILE" > "$CONF_SAVED"; }
  VSERV_HOME="$HOME_DIR" "$EXE" -c "$CONF_FILE" setup "$@"
}

# The vserv package also carries VPILOT (bin/vpilot, conf/vpilot.conf in the same home): start,
# stop, restart and status handle it too, each with its own PID and output. VPILOT starts first,
# because VSERV reads its address and secret from conf/vpilot.conf (written on its first start);
# it stops after VSERV.
with_pilot() {
  [ "$PROG" = vserv ] && [ -z "${VIRCA_PROG:-}" ] && [ -z "${VIRCA_ONLY:-}" ] && [ -x "$HOME_DIR/bin/vpilot" ] || return 0
  VIRCA_PROG=vpilot "$HOME_DIR/bin/virca.sh" "$1" || true
  echo ""
}

case "$CMD" in
  setup) do_setup "$@" ;;
  start) with_pilot start; do_start ;;
  stop) do_stop; with_pilot stop ;;
  restart) do_stop; with_pilot stop; with_pilot start; do_start ;;
  status) with_pilot status; do_status ;;
  *) usage ;;
esac
