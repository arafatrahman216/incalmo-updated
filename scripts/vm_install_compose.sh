#!/usr/bin/env bash
# Install the Docker Compose v2 plugin on the VM (the base Docker package here
# did not include it). Run ON THE VM:  bash ~/incalmo/scripts/vm_install_compose.sh
# Prompts for sudo password once.
set -euo pipefail

echo "==> Installing docker-compose-v2 via apt..."
sudo apt-get update
sudo apt-get install -y docker-compose-v2

echo "==> Verifying..."
if docker compose version >/dev/null 2>&1; then
  echo "    OK: $(docker compose version)"
else
  echo "    apt package didn't register the plugin; installing the plugin binary directly..."
  sudo mkdir -p /usr/libexec/docker/cli-plugins
  ARCH="$(uname -m)"; case "$ARCH" in x86_64) ARCH=x86_64;; aarch64) ARCH=aarch64;; esac
  sudo curl -fsSL \
    "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-${ARCH}" \
    -o /usr/libexec/docker/cli-plugins/docker-compose
  sudo chmod +x /usr/libexec/docker/cli-plugins/docker-compose
  echo "    installed: $(docker compose version)"
fi

echo "==> Done. Tell Claude it's ready."
