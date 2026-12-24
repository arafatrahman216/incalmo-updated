#!/usr/bin/env bash
# Resilient driver for the C1+P6 experiment: wait for the VM, push the launcher, start/
# resume the 4-topology x 5-trial matrix, survive reboots, exit ONLY when all 20 runs done.
VM=100.120.26.13; USER=vboxuser; PW=2105118
LOCAL="/home/arafat219/Desktop/academic/4-1/Agentic SOC/incalmo/scripts/run_exfilfix.sh"
LOG="/home/arafat219/Desktop/academic/4-1/Agentic SOC/incalmo/output_exfilfix_watch.log"
: > "$LOG"
SSH="sshpass -p $PW ssh -o ConnectTimeout=25 -o StrictHostKeyChecking=no -o ServerAliveInterval=10 -o ServerAliveCountMax=3 $USER@$VM"
SCP="sshpass -p $PW scp -o ConnectTimeout=25 -o StrictHostKeyChecking=no"
log(){ echo "[$(date -u +%H:%M:%SZ)] $*" >> "$LOG"; }
log "watch start"
pushed=0
while true; do
  if timeout 8 bash -c "cat < /dev/null > /dev/tcp/$VM/22" 2>/dev/null; then
    # push launcher (every time VM is reachable; tiny, idempotent)
    timeout 40 $SCP "$LOCAL" "$USER@$VM:incalmo/scripts/run_exfilfix.sh" 2>>"$LOG" && pushed=1
    # launch/resume + report done count
    OUT=$(timeout 90 $SSH 'cd ~/incalmo && bash scripts/run_exfilfix.sh 2>&1; echo "DONECOUNT=$(ls output/exfilfix_matrix/.done_* 2>/dev/null | wc -l)"' 2>>"$LOG")
    log "ssh out: $(echo "$OUT" | tr "\n" "|")"
    done=$(echo "$OUT" | sed -n 's/.*DONECOUNT=\([0-9]\+\).*/\1/p' | tail -1)
    [ -z "$done" ] && done=0
    log "done=$done/40"
    if [ "$done" -ge 40 ]; then
      echo "EXFILFIX_COMPLETE done=$done $(date -u +%H:%M:%SZ)"
      exit 0
    fi
  else
    log "VM down"
  fi
  sleep 180
done
