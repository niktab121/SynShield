#!/bin/bash
# SynShield - Script d'installation Ubuntu
# Usage: sudo bash scripts/install.sh
set -e

WORKDIR="$(cd "$(dirname "$0")/.." && pwd)"
SYSTEMD_DIR="/etc/systemd/system"

echo "[*] Répertoire d'installation : $WORKDIR"

echo "[*] Installation des dépendances système..."
apt-get update -q
apt-get install -y --no-install-recommends \
    fping nmap python3-pip python3-venv \
    libpcap-dev iptables iproute2 net-tools

echo "[*] Installation des dépendances Python (system-wide)..."
pip3 install --break-system-packages -r "$WORKDIR/requirements.txt"

echo "[*] Création des dossiers nécessaires..."
mkdir -p "$WORKDIR/logs" "$WORKDIR/data/backups" "$WORKDIR/reports"

echo "[*] Initialisation d'une base de données propre..."
rm -f "$WORKDIR/data/siem.db"
rm -f "$WORKDIR/dashboard/data/siem.db"
echo "    Base de données réinitialisée."

echo "[*] Attribution des capacités réseau à Python (remplace sudo)..."
PYTHON_BIN=$(readlink -f "$(which python3)")
setcap cap_net_raw,cap_net_admin+eip "$PYTHON_BIN"
echo "    Capacités accordées à : $PYTHON_BIN"

echo "[*] Copie de la config par défaut si absente..."
if [ ! -f "$WORKDIR/config.json" ]; then
    cp "$WORKDIR/config/config.default.json" "$WORKDIR/config.json"
    echo "    config.json créé — pensez à le personnaliser."
fi

echo "[*] Enregistrement du chemin d'installation..."
mkdir -p /etc/synshield
echo "$WORKDIR" > /etc/synshield/path
cp "$WORKDIR/scripts/uninstall.sh" /etc/synshield/uninstall.sh
chmod +x /etc/synshield/uninstall.sh
echo "    Désinstallation disponible : sudo bash /etc/synshield/uninstall.sh"

echo "[*] Installation du service systemd..."
sed "s|%%WORKDIR%%|$WORKDIR|g" \
    "$WORKDIR/systemd/synshield.service" \
    > "$SYSTEMD_DIR/synshield.service"
echo "    $SYSTEMD_DIR/synshield.service installé"

systemctl daemon-reload
systemctl enable synshield.service
echo "    Service activé (démarrage automatique au boot)"

echo ""
echo "[OK] Installation terminée."
echo ""
echo "  Démarrer   : sudo systemctl start synshield"
echo "  Arrêter    : sudo systemctl stop synshield"
echo "  Redémarrer : sudo systemctl restart synshield"
echo "  Logs       : journalctl -u synshield -f"
echo ""
echo "  Dashboard  : http://localhost:5000"
echo "  Config      : $WORKDIR/config.json"
echo ""echo "Pensez à personnaliser votre config.json avant de démarrer le service !"