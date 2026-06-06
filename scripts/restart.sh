#!/bin/bash
# Usage: sudo bash scripts/restart.sh
set -e

echo "[*] Redémarrage de SynShield..."
systemctl restart synshield.service
echo "[OK] SynShield redémarré."
echo "     Logs : journalctl -u synshield -f"
