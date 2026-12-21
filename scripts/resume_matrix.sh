#!/bin/bash
cd ~/incalmo
[ -f output/matrix_bc_clean.done ] && { echo "pipeline COMPLETE"; exit 0; }
screen -wipe >/dev/null 2>&1
screen -ls 2>/dev/null | grep -q "[.]m3fin[[:space:]]" && { echo "m3fin already running"; exit 0; }
screen -dmS m3fin bash scripts/finish_matrix.sh
sleep 2; screen -ls | grep m3fin
