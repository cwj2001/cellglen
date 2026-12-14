#!/usr/bin/env bash
set -u

DEPLOY_DIR="${1:-/var/lib/cellglen}"
OUT_FILE="${2:-/tmp/cellglen-telemetry.jsonl}"
INTERVAL="${3:-30}"
CGROUP_ROOT="${4:-/sys/fs/cgroup/cellglen-workload}"

mkdir -p "$(dirname "$OUT_FILE")"

while true; do
  TS=$(date -Iseconds)
  PID=$(cat "$DEPLOY_DIR/controller.pid" 2>/dev/null || echo 0)
  if ! [ "$PID" -gt 0 ] 2>/dev/null || ! [ -r "/proc/$PID/status" ]; then
    PID=$(pgrep -xo cellglen 2>/dev/null || echo 0)
  fi
  if [ "$PID" -gt 0 ] 2>/dev/null && [ -r "/proc/$PID/status" ]; then
    RSS_KB=$(awk '/^VmRSS:/ {print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)
    THREADS=$(awk '/^Threads:/ {print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)
    PSS_KB=$(awk '/^Pss:/ {s+=$2} END {print s+0}' "/proc/$PID/smaps_rollup" 2>/dev/null || echo 0)
    FD_TOTAL=$(ls -1 "/proc/$PID/fd" 2>/dev/null | wc -l | tr -d '[:space:]')
    FD_LINKS=$(ls -l "/proc/$PID/fd" 2>/dev/null || true)
    FD_SOCK=$(printf '%s\n' "$FD_LINKS" | grep -c 'socket:' 2>/dev/null || true)
    FD_TIMER=$(printf '%s\n' "$FD_LINKS" | grep -c 'timerfd' 2>/dev/null || true)
    FD_SQLITE=$(printf '%s\n' "$FD_LINKS" | grep -c '\.sqlite' 2>/dev/null || true)
    FD_PIPE=$(printf '%s\n' "$FD_LINKS" | grep -c 'pipe:' 2>/dev/null || true)
  else
    RSS_KB=0; PSS_KB=0; THREADS=0; FD_TOTAL=0; FD_SOCK=0; FD_TIMER=0; FD_SQLITE=0; FD_PIPE=0
  fi

  LOAD1=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo 0)
  MEM_USED_MB=$(free -m 2>/dev/null | awk '/^Mem:/ {print $3}')

  FC_PROCS=$( (pgrep -x firecracker 2>/dev/null || true) | wc -l | tr -d '[:space:]' )
  HELPER_PROCS=$( (pgrep -x vmm-helper 2>/dev/null || true) | wc -l | tr -d '[:space:]' )
  NETNS=$(ip netns list 2>/dev/null | grep -c '^cgvm-' 2>/dev/null || true)
  CGV=$(ip -o link show 2>/dev/null | grep -c 'cgv' 2>/dev/null || true)
  CG_DIRS=$( (find $CGROUP_ROOT -mindepth 1 -maxdepth 2 -type d 2>/dev/null || true) | wc -l | tr -d '[:space:]' )

  EXEC_DIR="$DEPLOY_DIR/data/execution"
  [ -d "$EXEC_DIR" ] || EXEC_DIR="$DEPLOY_DIR/data"
  OUTCOMES=$( (find "$EXEC_DIR/outcomes" -maxdepth 1 -type f 2>/dev/null || true) | wc -l | tr -d '[:space:]' )
  AGENT_KB=$(du -k "$EXEC_DIR/agent.sqlite" 2>/dev/null | awk '{print $1}')
  WAL_KB=$(du -k "$EXEC_DIR/agent.sqlite-wal" 2>/dev/null | awk '{print $1}')
  RES_KB=$(du -k "$DEPLOY_DIR/resources/resources.sqlite" 2>/dev/null | awk '{print $1}')
  AUDIT_KB=$(du -k "$EXEC_DIR/egress-audit.sqlite" 2>/dev/null | awk '{print $1}')
  SEC_KB=$(du -k "$DEPLOY_DIR/data/secrets.sqlite" 2>/dev/null | awk '{print $1}')
  HOME_MB=$(du -sm "$DEPLOY_DIR/home" 2>/dev/null | awk '{print $1}')

  SECURE_KB=$(sudo du -k /var/log/secure 2>/dev/null | awk '{print $1}')
  JOURNAL_STR=$(sudo journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[KMGT]' | head -n1)
  DF_AVAIL_KB=$(df -k "$DEPLOY_DIR" 2>/dev/null | awk 'NR==2 {print $4}')
  DF_IPCT=$(df -i "$DEPLOY_DIR" 2>/dev/null | awk 'NR==2 {gsub("%","",$5); print $5}')
  DMESG_OOM=$(sudo dmesg 2>/dev/null | grep -ciE 'Out of memory|killed process|BUG:|hung_task' 2>/dev/null || true)

  printf '{"ts":"%s","pid":%s,"load1":%s,"mem_used_mb":%s,"rss_kb":%s,"pss_kb":%s,"threads":%s,"fd_total":%s,"fd_sock":%s,"fd_timer":%s,"fd_sqlite":%s,"fd_pipe":%s,"fc_procs":%s,"helper_procs":%s,"netns":%s,"cgv":%s,"cg_dirs":%s,"outcomes":%s,"agent_kb":%s,"wal_kb":%s,"res_kb":%s,"audit_kb":%s,"sec_kb":%s,"home_mb":%s,"secure_log_kb":%s,"journal":"%s","df_avail_kb":%s,"df_ipct":%s,"dmesg_err":%s}\n' \
    "$TS" "${PID:-0}" "${LOAD1:-0}" "${MEM_USED_MB:-0}" "${RSS_KB:-0}" "${PSS_KB:-0}" "${THREADS:-0}" "${FD_TOTAL:-0}" "${FD_SOCK:-0}" "${FD_TIMER:-0}" "${FD_SQLITE:-0}" "${FD_PIPE:-0}" \
    "${FC_PROCS:-0}" "${HELPER_PROCS:-0}" "${NETNS:-0}" "${CGV:-0}" "${CG_DIRS:-0}" \
    "${OUTCOMES:-0}" "${AGENT_KB:-0}" "${WAL_KB:-0}" "${RES_KB:-0}" "${AUDIT_KB:-0}" "${SEC_KB:-0}" "${HOME_MB:-0}" \
    "${SECURE_KB:-0}" "${JOURNAL_STR:-0M}" "${DF_AVAIL_KB:-0}" "${DF_IPCT:-0}" "${DMESG_OOM:-0}" >> "$OUT_FILE"

  sleep "$INTERVAL"
done
