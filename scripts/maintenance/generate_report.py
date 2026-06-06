#!/usr/bin/env python3
"""
generate_report.py — Generateur de rapport HTML pour SynShield

Produit un rapport autonome (fichier HTML unique, pas de dependances externes)
avec les statistiques d'attaques, IPs bloquees et alertes.

Usage:
    python3 scripts/maintenance/generate_report.py [--period N] [--output path/report.html]

Options:
    --period N      Couvrir les N derniers jours (defaut: 7, 0 = tout)
    --output FILE   Chemin de sortie (defaut: reports/report_YYYYMMDD_HHMMSS.html)
"""

import sqlite3
import os
import sys
import argparse
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, BASE_DIR)

DB_PATH = os.path.join(BASE_DIR, "data", "siem.db")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")


# ─── Requetes DB ────────────────────────────────────────────────────────────

def fetch_stats(conn, cutoff_sql):
    where_ts  = f"WHERE timestamp  >= {cutoff_sql}" if cutoff_sql else ""
    where_bat = f"WHERE blocked_at >= {cutoff_sql}" if cutoff_sql else ""

    total_attacks  = conn.execute(f"SELECT COUNT(*) FROM attacks {where_ts}").fetchone()[0]
    blocked_count  = conn.execute(f"SELECT COUNT(*) FROM attacks {where_ts} AND status='BLOCKED'" if cutoff_sql else "SELECT COUNT(*) FROM attacks WHERE status='BLOCKED'").fetchone()[0]
    unique_ips     = conn.execute(f"SELECT COUNT(DISTINCT attacker_ip) FROM attacks {where_ts}").fetchone()[0]
    total_alerts   = conn.execute(f"SELECT COUNT(*) FROM alert_logs {where_ts}").fetchone()[0]
    critical_count = conn.execute(f"SELECT COUNT(*) FROM alert_logs {where_ts} AND level='CRITICAL'" if cutoff_sql else "SELECT COUNT(*) FROM alert_logs WHERE level='CRITICAL'").fetchone()[0]
    blocked_ips_n  = conn.execute(f"SELECT COUNT(*) FROM blocked_ips {where_bat} AND status='ACTIVE'" if cutoff_sql else "SELECT COUNT(*) FROM blocked_ips WHERE status='ACTIVE'").fetchone()[0]

    return {
        "total_attacks":  total_attacks,
        "blocked_count":  blocked_count,
        "unique_ips":     unique_ips,
        "total_alerts":   total_alerts,
        "critical_count": critical_count,
        "blocked_ips_n":  blocked_ips_n,
    }


def fetch_top_attackers(conn, cutoff_sql, limit=10):
    where = f"WHERE timestamp >= {cutoff_sql}" if cutoff_sql else ""
    return conn.execute(f"""
        SELECT attacker_ip, COUNT(*) as nb, MAX(syn_count) as max_syn, MAX(syn_ack_ratio) as max_ratio
        FROM attacks {where}
        GROUP BY attacker_ip ORDER BY nb DESC LIMIT {limit}
    """).fetchall()


def fetch_recent_attacks(conn, cutoff_sql, limit=20):
    where = f"WHERE timestamp >= {cutoff_sql}" if cutoff_sql else ""
    return conn.execute(f"""
        SELECT id, timestamp, attacker_ip, victim_ip, victim_port,
               syn_count, ack_count, syn_ack_ratio, status
        FROM attacks {where} ORDER BY timestamp DESC LIMIT {limit}
    """).fetchall()


def fetch_recent_alerts(conn, cutoff_sql, limit=20):
    where = f"WHERE timestamp >= {cutoff_sql}" if cutoff_sql else ""
    return conn.execute(f"""
        SELECT level, message, timestamp FROM alert_logs {where}
        ORDER BY timestamp DESC LIMIT {limit}
    """).fetchall()


def fetch_blocked_ips(conn, cutoff_sql):
    where = f"WHERE blocked_at >= {cutoff_sql}" if cutoff_sql else ""
    return conn.execute(f"""
        SELECT ip_address, blocked_at, unblock_at, status
        FROM blocked_ips {where} ORDER BY blocked_at DESC
    """).fetchall()


# ─── Rendu HTML ─────────────────────────────────────────────────────────────

def badge_status(status):
    if status == "BLOCKED":
        return '<span style="background:#ef444420;color:#ef4444;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid #ef444440;">Bloque</span>'
    if status == "ACTIVE":
        return '<span style="background:#ef444420;color:#ef4444;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid #ef444440;">Actif</span>'
    if status in ("UNBLOCKED", "EXPIRED"):
        return '<span style="background:#10b98120;color:#10b981;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid #10b98140;">Termine</span>'
    return f'<span style="background:#6366f120;color:#6366f1;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;">{status}</span>'


def badge_level(level):
    if level == "CRITICAL":
        return '<span style="background:#ef444420;color:#ef4444;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid #ef444440;">Critical</span>'
    if level == "WARNING":
        return '<span style="background:#f9731620;color:#f97316;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid #f9731640;">Warning</span>'
    return '<span style="background:#3b82f620;color:#3b82f6;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid #3b82f640;">Info</span>'


def stat_card(value, label, color):
    return f"""
    <div style="background:#1e2130;border:1px solid #2a2f45;border-radius:12px;padding:20px 24px;flex:1;min-width:140px;">
        <div style="font-size:28px;font-weight:800;color:{color};font-family:monospace;">{value}</div>
        <div style="font-size:12px;color:#6b7280;margin-top:4px;font-weight:500;">{label}</div>
    </div>"""


def section_title(title, icon=""):
    return f"""
    <div style="display:flex;align-items:center;gap:10px;margin:32px 0 14px;">
        <div style="width:4px;height:20px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:2px;"></div>
        <h2 style="font-size:15px;font-weight:700;color:#e2e8f0;margin:0;">{icon} {title}</h2>
    </div>"""


def table_style():
    return "width:100%;border-collapse:collapse;font-size:12px;"


def th_style():
    return "padding:10px 14px;text-align:left;background:#161929;color:#6b7280;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid #2a2f45;"


def td_style(alt=False):
    bg = "#1a1f33" if alt else "#1e2130"
    return f"padding:9px 14px;border-bottom:1px solid #2a2f4560;background:{bg};color:#cbd5e1;"


def build_html(stats, top_attackers, recent_attacks, recent_alerts, blocked_ips, period_label, generated_at):
    rows_attackers = ""
    for i, r in enumerate(top_attackers):
        rows_attackers += f"""
        <tr>
            <td style="{td_style(i%2)}"><span style="font-family:monospace;color:#f87171;font-weight:700;">{r[0]}</span></td>
            <td style="{td_style(i%2)}">{r[1]}</td>
            <td style="{td_style(i%2)}">{r[2]}</td>
            <td style="{td_style(i%2)}"><span style="color:#fb923c;font-weight:700;">{r[3]:.1f}x</span></td>
        </tr>"""
    if not rows_attackers:
        rows_attackers = f'<tr><td colspan="4" style="{td_style()};text-align:center;color:#4b5563;padding:24px;">Aucune donnee</td></tr>'

    rows_attacks = ""
    for i, r in enumerate(recent_attacks):
        rows_attacks += f"""
        <tr>
            <td style="{td_style(i%2)}"><span style="color:#6b7280;font-family:monospace;">#{r[0]}</span></td>
            <td style="{td_style(i%2)}"><span style="font-family:monospace;color:#94a3b8;">{r[1]}</span></td>
            <td style="{td_style(i%2)}"><span style="font-family:monospace;color:#f87171;font-weight:700;">{r[2]}</span></td>
            <td style="{td_style(i%2)}"><span style="font-family:monospace;">{r[3]}:{r[4]}</span></td>
            <td style="{td_style(i%2)}">{r[5]} / <span style="color:#34d399;">{r[6]}</span></td>
            <td style="{td_style(i%2)}"><span style="color:#fb923c;font-weight:700;">{r[7]:.1f}x</span></td>
            <td style="{td_style(i%2)}">{badge_status(r[8])}</td>
        </tr>"""
    if not rows_attacks:
        rows_attacks = f'<tr><td colspan="7" style="{td_style()};text-align:center;color:#4b5563;padding:24px;">Aucune attaque enregistree</td></tr>'

    rows_alerts = ""
    for i, r in enumerate(recent_alerts):
        rows_alerts += f"""
        <tr>
            <td style="{td_style(i%2)}">{badge_level(r[0])}</td>
            <td style="{td_style(i%2)}">{r[1]}</td>
            <td style="{td_style(i%2)}"><span style="font-family:monospace;color:#94a3b8;">{r[2]}</span></td>
        </tr>"""
    if not rows_alerts:
        rows_alerts = f'<tr><td colspan="3" style="{td_style()};text-align:center;color:#4b5563;padding:24px;">Aucune alerte</td></tr>'

    rows_blocked = ""
    for i, r in enumerate(blocked_ips):
        rows_blocked += f"""
        <tr>
            <td style="{td_style(i%2)}"><span style="font-family:monospace;color:#f87171;font-weight:700;">{r[0]}</span></td>
            <td style="{td_style(i%2)}"><span style="font-family:monospace;color:#94a3b8;">{r[1]}</span></td>
            <td style="{td_style(i%2)}"><span style="font-family:monospace;color:#94a3b8;">{r[2] or '—'}</span></td>
            <td style="{td_style(i%2)}">{badge_status(r[3])}</td>
        </tr>"""
    if not rows_blocked:
        rows_blocked = f'<tr><td colspan="4" style="{td_style()};text-align:center;color:#4b5563;padding:24px;">Aucune IP bloquee</td></tr>'

    th = th_style()

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SynShield — Rapport de securite</title>
</head>
<body style="margin:0;padding:0;background:#0f1117;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#e2e8f0;">

<!-- Header -->
<div style="background:linear-gradient(135deg,#1a1f33 0%,#161929 100%);border-bottom:1px solid #2a2f45;padding:28px 40px;">
    <div style="max-width:1100px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
        <div style="display:flex;align-items:center;gap:14px;">
            <div style="width:44px;height:44px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:22px;">&#x1F6E1;</div>
            <div>
                <div style="font-size:20px;font-weight:800;color:#e2e8f0;letter-spacing:-.3px;">SynShield</div>
                <div style="font-size:12px;color:#6b7280;">Rapport de securite — {period_label}</div>
            </div>
        </div>
        <div style="text-align:right;">
            <div style="font-size:11px;color:#6b7280;">Genere le</div>
            <div style="font-size:13px;font-family:monospace;color:#94a3b8;">{generated_at}</div>
        </div>
    </div>
</div>

<div style="max-width:1100px;margin:0 auto;padding:32px 40px 60px;">

    <!-- Statistiques globales -->
    {section_title("Vue d'ensemble", "&#x1F4CA;")}
    <div style="display:flex;flex-wrap:wrap;gap:12px;margin-bottom:8px;">
        {stat_card(stats['total_attacks'],  "Attaques detectees",  "#6366f1")}
        {stat_card(stats['blocked_count'],  "Attaques bloquees",   "#ef4444")}
        {stat_card(stats['unique_ips'],     "IPs sources uniques", "#f97316")}
        {stat_card(stats['blocked_ips_n'],  "IPs actuelmt bloquees","#ef4444")}
        {stat_card(stats['total_alerts'],   "Alertes totales",     "#3b82f6")}
        {stat_card(stats['critical_count'], "Alertes critiques",   "#ef4444")}
    </div>

    <!-- Top attaquants -->
    {section_title("Top 10 attaquants", "&#x1F3AF;")}
    <div style="background:#1e2130;border:1px solid #2a2f45;border-radius:12px;overflow:hidden;">
        <table style="{table_style()}">
            <thead><tr>
                <th style="{th}">Adresse IP</th>
                <th style="{th}">Nb attaques</th>
                <th style="{th}">Max SYN</th>
                <th style="{th}">Max ratio</th>
            </tr></thead>
            <tbody>{rows_attackers}</tbody>
        </table>
    </div>

    <!-- Attaques recentes -->
    {section_title("Dernieres attaques (20)", "&#x26A1;")}
    <div style="background:#1e2130;border:1px solid #2a2f45;border-radius:12px;overflow:hidden;overflow-x:auto;">
        <table style="{table_style()}">
            <thead><tr>
                <th style="{th}">ID</th>
                <th style="{th}">Horodatage</th>
                <th style="{th}">Attaquant</th>
                <th style="{th}">Cible</th>
                <th style="{th}">SYN / ACK</th>
                <th style="{th}">Ratio</th>
                <th style="{th}">Statut</th>
            </tr></thead>
            <tbody>{rows_attacks}</tbody>
        </table>
    </div>

    <!-- IPs bloquees -->
    {section_title("IPs bloquees", "&#x1F6AB;")}
    <div style="background:#1e2130;border:1px solid #2a2f45;border-radius:12px;overflow:hidden;">
        <table style="{table_style()}">
            <thead><tr>
                <th style="{th}">Adresse IP</th>
                <th style="{th}">Bloquee le</th>
                <th style="{th}">Deblocage prevu</th>
                <th style="{th}">Statut</th>
            </tr></thead>
            <tbody>{rows_blocked}</tbody>
        </table>
    </div>

    <!-- Alertes -->
    {section_title("Journal des alertes (20)", "&#x1F514;")}
    <div style="background:#1e2130;border:1px solid #2a2f45;border-radius:12px;overflow:hidden;">
        <table style="{table_style()}">
            <thead><tr>
                <th style="{th}">Niveau</th>
                <th style="{th}">Message</th>
                <th style="{th}">Horodatage</th>
            </tr></thead>
            <tbody>{rows_alerts}</tbody>
        </table>
    </div>

    <!-- Footer -->
    <div style="margin-top:40px;padding-top:20px;border-top:1px solid #2a2f45;text-align:center;color:#374151;font-size:11px;">
        SynShield — Rapport genere automatiquement le {generated_at}
    </div>

</div>
</body>
</html>"""


# ─── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Generateur de rapport SynShield")
    parser.add_argument("--period", type=int, default=7,
                        help="Couvrir les N derniers jours (0 = tout, defaut: 7)")
    parser.add_argument("--output", type=str, default=None,
                        help="Chemin du fichier HTML de sortie")
    args = parser.parse_args()

    if not os.path.exists(DB_PATH):
        print(f"[ERREUR] Base introuvable : {DB_PATH}")
        sys.exit(1)

    os.makedirs(REPORTS_DIR, exist_ok=True)

    now = datetime.now()
    timestamp = now.strftime("%Y%m%d_%H%M%S")
    output_path = args.output or os.path.join(REPORTS_DIR, f"report_{timestamp}.html")

    if args.period > 0:
        cutoff_sql = f"datetime('now', '-{args.period} days')"
        period_label = f"7 derniers jours" if args.period == 7 else f"{args.period} derniers jours"
    else:
        cutoff_sql = None
        period_label = "Historique complet"

    conn = sqlite3.connect(DB_PATH)

    try:
        stats         = fetch_stats(conn, cutoff_sql)
        top_attackers = fetch_top_attackers(conn, cutoff_sql)
        recent_attacks= fetch_recent_attacks(conn, cutoff_sql)
        recent_alerts = fetch_recent_alerts(conn, cutoff_sql)
        blocked_ips   = fetch_blocked_ips(conn, cutoff_sql)
    finally:
        conn.close()

    html = build_html(
        stats, top_attackers, recent_attacks, recent_alerts, blocked_ips,
        period_label, now.strftime("%Y-%m-%d %H:%M:%S")
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print("=" * 55)
    print(f"  SynShield — Rapport genere")
    print("=" * 55)
    print(f"  Periode   : {period_label}")
    print(f"  Attaques  : {stats['total_attacks']}")
    print(f"  Alertes   : {stats['total_alerts']}")
    print(f"  IPs bloq. : {stats['blocked_ips_n']}")
    print(f"  Fichier   : {output_path}")
    print("=" * 55)


if __name__ == "__main__":
    main()
