#!/usr/bin/env python3
"""
optimize_db.py — Maintenance de la base de donnees SynShield

Purge les anciennes entrees et optimise le fichier SQLite.
N'interfere pas avec le fonctionnement du SIEM.

Usage:
    python3 scripts/maintenance/optimize_db.py [--retention-days N] [--dry-run]
"""

import sqlite3
import os
import sys
import argparse
from datetime import datetime

# Remonter a la racine du projet
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, BASE_DIR)

DB_PATH = os.path.join(BASE_DIR, "data", "siem.db")

TABLES_WITH_DATE = [
    ("attacks",    "timestamp"),
    ("blocked_ips","blocked_at"),
    ("alert_logs", "timestamp"),
]


def get_size(path):
    """Retourne la taille du fichier en Ko."""
    return os.path.getsize(path) / 1024 if os.path.exists(path) else 0


def count_rows(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def purge_old_records(conn, retention_days, dry_run):
    """Supprime les entrees plus anciennes que retention_days jours."""
    total_deleted = 0
    cutoff = f"datetime('now', '-{retention_days} days')"

    for table, col in TABLES_WITH_DATE:
        before = count_rows(conn, table)
        if not dry_run:
            conn.execute(f"DELETE FROM {table} WHERE {col} < {cutoff}")
        after = count_rows(conn, table) if not dry_run else before
        deleted = before - after
        total_deleted += deleted
        label = "(simulation)" if dry_run else ""
        print(f"  [{table}]  {before} lignes -> {after} lignes  ({deleted} supprimees) {label}")

    if not dry_run:
        conn.commit()

    return total_deleted


def optimize(conn, dry_run):
    """Lance ANALYZE puis VACUUM."""
    if dry_run:
        print("  ANALYZE / VACUUM  (ignorees en mode dry-run)")
        return
    conn.execute("ANALYZE")
    print("  ANALYZE  OK")
    # VACUUM doit etre lance hors transaction
    conn.isolation_level = None
    conn.execute("VACUUM")
    conn.isolation_level = ""
    print("  VACUUM   OK")


def main():
    parser = argparse.ArgumentParser(description="Optimisation de la base SynShield")
    parser.add_argument(
        "--retention-days", type=int, default=90,
        help="Conserver les donnees des N derniers jours (defaut: 90)"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Simuler sans modifier la base"
    )
    args = parser.parse_args()

    if not os.path.exists(DB_PATH):
        print(f"[ERREUR] Base introuvable : {DB_PATH}")
        sys.exit(1)

    size_before = get_size(DB_PATH)
    print("=" * 55)
    print(f"  SynShield — Optimisation DB  ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')})")
    print("=" * 55)
    print(f"  Fichier   : {DB_PATH}")
    print(f"  Taille    : {size_before:.1f} Ko")
    print(f"  Retention : {args.retention_days} jours")
    if args.dry_run:
        print("  Mode      : DRY-RUN (aucune modification)")
    print()

    conn = sqlite3.connect(DB_PATH)

    try:
        print("[1/2] Purge des anciennes entrees :")
        deleted = purge_old_records(conn, args.retention_days, args.dry_run)

        print()
        print("[2/2] Optimisation SQLite :")
        optimize(conn, args.dry_run)

    finally:
        conn.close()

    size_after = get_size(DB_PATH)
    saved = size_before - size_after

    print()
    print("=" * 55)
    print(f"  Lignes supprimees : {deleted}")
    print(f"  Taille apres      : {size_after:.1f} Ko")
    if not args.dry_run and saved > 0:
        print(f"  Espace recupere   : {saved:.1f} Ko")
    print("  Termine.")
    print("=" * 55)


if __name__ == "__main__":
    main()
