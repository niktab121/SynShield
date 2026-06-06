#!/bin/bash
# Usage: sudo bash scripts/start.sh
set -e

echo "[*] Démarrage de SynShield..."
systemctl start synshield.service
echo "[OK] SynShield démarré."
echo "     Statut  : sudo systemctl status synshield"
echo "     Logs    : journalctl -u synshield -f"
echo "     Dashboard : http://localhost:5000"
