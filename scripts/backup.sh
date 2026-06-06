#!/bin/bash
# SynShield - Sauvegarde de la base de données et de la config
# Usage: bash scripts/backup.sh
WORKDIR="$(cd "$(dirname "$0")/.." && pwd)"
BACKUP_DIR="$WORKDIR/data/backups"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

mkdir -p "$BACKUP_DIR"

echo "[*] Sauvegarde en cours..."

# Base de données SQLite
DB_FILE="$WORKDIR/data/siem.db"
if [ -f "$DB_FILE" ]; then
    cp "$DB_FILE" "$BACKUP_DIR/siem_${TIMESTAMP}.db"
    echo "    DB  → $BACKUP_DIR/siem_${TIMESTAMP}.db"
else
    echo "    DB  : aucune base trouvée ($DB_FILE)"
fi

# Config
CONFIG_FILE="$WORKDIR/config.json"
if [ -f "$CONFIG_FILE" ]; then
    cp "$CONFIG_FILE" "$BACKUP_DIR/config_${TIMESTAMP}.json"
    echo "    CFG → $BACKUP_DIR/config_${TIMESTAMP}.json"
fi

# Nettoyage : garder seulement les 10 dernières sauvegardes
cd "$BACKUP_DIR"
ls -t siem_*.db   2>/dev/null | tail -n +11 | xargs -r rm --
ls -t config_*.json 2>/dev/null | tail -n +11 | xargs -r rm --

echo "[OK] Sauvegarde terminée : $BACKUP_DIR"
