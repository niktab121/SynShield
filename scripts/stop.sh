#!/bin/bash
# Usage: sudo bash scripts/stop.sh
set -e

echo "[*] Arrêt de SynShield..."
systemctl stop synshield.service
echo "[OK] SynShield arrêté."
