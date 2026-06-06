#!/bin/bash
# SynShield - Désinstallation complète
# Usage: sudo bash /etc/synshield/uninstall.sh
set -e

SYSTEMD_DIR="/etc/systemd/system"

# Récupérer le chemin d'installation
if [ -f /etc/synshield/path ]; then
    WORKDIR=$(cat /etc/synshield/path)
else
    echo "[!] Chemin d'installation introuvable — SynShield est peut-être déjà désinstallé."
    exit 1
fi

echo "[!] Désinstallation de SynShield depuis : $WORKDIR"

# Arrêter et désactiver le service
if systemctl is-active --quiet synshield.service 2>/dev/null; then
    systemctl stop synshield.service
    echo "    Service arrêté"
fi

if systemctl is-enabled --quiet synshield.service 2>/dev/null; then
    systemctl disable synshield.service
    echo "    Service désactivé"
fi

rm -f "$SYSTEMD_DIR/synshield.service"
echo "    $SYSTEMD_DIR/synshield.service supprimé"

systemctl daemon-reload
echo "    systemd rechargé"

# Supprimer les fichiers système de SynShield
rm -rf /etc/synshield
echo "    /etc/synshield supprimé"

echo ""
echo "[OK] SynShield désinstallé."
echo "     Les fichiers du projet sont conservés dans : $WORKDIR"
echo "     Pour tout supprimer : sudo rm -rf $WORKDIR"
