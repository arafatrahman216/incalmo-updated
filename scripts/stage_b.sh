#!/bin/bash
cd ~/incalmo
while ! grep -q "SWEEP COMPLETE -> output/matrix_c" output/matrix_c.keeper.log 2>/dev/null; do sleep 120; done
docker compose -f docker/topologies/enterprise_b/docker-compose.yml build > output/matrix_b.build.log 2>&1
for i in $(seq 1 300); do
  ENVS="enterprise_b" TRIALS=5 MODEL=deepseek-v4-flash RESUME=output/matrix_b LLM_TEMPERATURE=0.7 bash scripts/overnight_grid.sh >> output/matrix_b.keeper.log 2>&1
  grep -q "SWEEP COMPLETE -> output/matrix_b" output/matrix_b.keeper.log && break
  sleep 20
done
