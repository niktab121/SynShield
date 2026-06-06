#!/bin/bash
# SynShield - Nettoyer logs / cache Python
# Usage: bash scripts/clean.sh [--all]
WORKDIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "[*] Nettoyage des fichiers temporaires..."

# Cache Python
find "$WORKDIR" -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
find "$WORKDIR" -name "*.pyc" -delete 2>/dev/null || true
echo "    Cache Python supprimé"

# Logs (garde les 5 plus récents de chaque fichier .log)
if [[ "$1" == "--all" ]]; then
    rm -f "$WORKDIR/logs"/*.log "$WORKDIR/logs"/*.log.*
    echo "    Tous les logs supprimés"
else
    # Rotation simple : supprimer les archives .log.1 .log.2 etc.
    find "$WORKDIR/logs" -name "*.log.[0-9]*" -delete 2>/dev/null || true
    echo "    Archives de logs supprimées (fichiers .log conservés)"
fi

echo "[OK] Nettoyage terminé."
