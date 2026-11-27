#!/usr/bin/env bash
# SPARTA AI Bastion DMZ simulator:  ./start.sh [start|stop|restart|status|test]
#   http://127.0.0.1:8960  (SPARTA_PORT to change; SPARTA_HOST=0.0.0.0 to expose - no login)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${SPARTA_PORT:-8960}"
LOG="$ROOT/logs/server.log"; mkdir -p "$ROOT/logs"
pid_on() { ss -ltnpH "sport = :$PORT" 2>/dev/null | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2 || true; }

stop() {
  local pid; pid="$(pid_on)"
  if [ -n "$pid" ]; then
    if [ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" = "$ROOT" ]; then kill "$pid"; echo "stopped (pid $pid)";
    else echo "port $PORT is used by another program (pid $pid) - not touching it"; exit 1; fi
  fi
}
start() {
  stop
  cd "$ROOT"
  SPARTA_PORT="$PORT" setsid nohup node server.js >"$LOG" 2>&1 < /dev/null &
  for _ in $(seq 1 25); do curl -fs "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && { echo "SPARTA simulator → http://127.0.0.1:$PORT"; return; }; sleep 0.2; done
  echo "did not start - see $LOG"; exit 1
}
case "${1:-start}" in
  start|restart) start ;;
  stop) stop ;;
  status) [ -n "$(pid_on)" ] && echo "running on $PORT (pid $(pid_on))" || echo "not running" ;;
  test) cd "$ROOT" && node --test tests/*.test.js ;;
  *) echo "usage: $0 [start|stop|restart|status|test]"; exit 1 ;;
esac
