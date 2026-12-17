#!/usr/bin/env bash
# One-time Docker setup on the VM so Incalmo's docker-compose demo can run here.
# Run ON THE VM:  bash ~/incalmo/scripts/vm_docker_setup.sh
# It will prompt for your sudo password (interactive, not stored anywhere).
set -euo pipefail

echo "==> Checking for existing Docker..."
if command -v docker >/dev/null 2>&1; then
  echo "    docker already installed: $(docker --version)"
else
  echo "==> Installing Docker Engine + compose plugin (get.docker.com)..."
  curl -fsSL https://get.docker.com | sudo sh
fi

echo "==> Enabling and starting the Docker daemon..."
sudo systemctl enable --now docker

echo "==> Adding '$USER' to the docker group (run docker without sudo)..."
if id -nG "$USER" | tr ' ' '\n' | grep -qx docker; then
  echo "    already in docker group"
else
  sudo usermod -aG docker "$USER"
  echo "    added. A FRESH LOGIN is required for this to take effect."
fi

echo
echo "==> Verifying (via sudo, works immediately):"
sudo docker info >/dev/null 2>&1 && echo "    daemon OK" || { echo "    daemon NOT responding"; exit 1; }
echo "    $(sudo docker compose version 2>/dev/null || echo 'compose plugin missing')"

echo
echo "============================================================"
echo "Docker is installed and the daemon is running."
echo
echo "IMPORTANT: for passwordless (non-sudo) 'docker', the group"
echo "change needs a fresh login. From your LAPTOP, recycle the"
echo "control socket so Claude's 'vm' commands pick up the group:"
echo
echo "    ssh -S ~/.vm.sock -O exit vboxuser@100.120.26.13"
echo "    ssh -M -f -N -S ~/.vm.sock vboxuser@100.120.26.13"
echo
echo "Then tell Claude it's done."
echo "============================================================"
