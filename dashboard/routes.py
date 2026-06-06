from flask import Blueprint, render_template, current_app, redirect, url_for, flash, request, Response
from flask_login import login_user, logout_user, login_required, UserMixin, current_user
import sqlite3
import os
import sys
import subprocess
import socket
import re
import time
from datetime import datetime

# fpdf2 est embarqué dans la racine du projet
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
from fpdf import FPDF as _FPDF
from src.utils.constants import DB_PATH, LOG_DIR
from dashboard.extensions import bcrypt, login_manager
from src.utils.helpers import save_config
from src.utils.constants import DEFAULT_CONFIG_FILE

dashboard_bp = Blueprint('dashboard', __name__)

# Cache pour le scan réseau — évite un nmap à chaque chargement de page
_devices_cache = None
_devices_cache_time = 0.0
DEVICES_CACHE_TTL = 30  # secondes

class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username

@login_manager.user_loader
def load_user(user_id):
    try:
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        conn.close()
        if user: return User(user['id'], user['username'])
    except: return None
    return None

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def is_private_ip(ip):
    """Vérifie si une IP appartient aux plages privées (RFC 1918)."""
    # Éviter localhost et les IP bizarres
    if ip.startswith("127."): return False
    
    return (
        ip.startswith("192.168.") or 
        ip.startswith("10.") or 
        (ip.startswith("172.") and len(ip.split(".")) > 1 and 16 <= int(ip.split(".")[1]) <= 31)
    )

def _ping_sweep(network_prefix):
    """Lance un ARP/ping sweep et retourne les IPs qui répondent.

    Ordre de préférence :
    1. arp-scan  — ARP natif, le plus fiable sur LAN (nécessite root ou cap net_raw)
    2. nmap -sn  — ARP si root, sinon ICMP (parse la sortie pour récupérer les IPs)
    3. fping     — ICMP rapide en fallback
    4. ping      — ping parallèle en dernier recours
    """
    subnet = network_prefix + "0/24"
    found = set()

    # 1. arp-scan (le plus fiable pour LAN — voit tout même sans réponse ICMP)
    try:
        out = subprocess.check_output(
            ["arp-scan", "--localnet", "--quiet"],
            stderr=subprocess.DEVNULL, timeout=15
        ).decode()
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0].startswith(network_prefix):
                found.add(parts[0])
        if found:
            return found
    except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.CalledProcessError):
        pass

    # 2. nmap -sn — parse la sortie pour récupérer les IPs directement
    try:
        out = subprocess.check_output(
            ["nmap", "-sn", "--max-rtt-timeout", "2000ms", "--max-retries", "1", subnet],
            stderr=subprocess.DEVNULL, timeout=30
        ).decode()
        for line in out.splitlines():
            # "Nmap scan report for 192.168.x.y" ou "Nmap scan report for hostname (192.168.x.y)"
            if "Nmap scan report for" in line:
                m = re.search(r'\(?([\d.]+)\)?$', line)
                if m and m.group(1).startswith(network_prefix):
                    found.add(m.group(1))
        if found:
            return found
    except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.CalledProcessError):
        pass

    # 3. fping
    try:
        out = subprocess.check_output(
            ["fping", "-g", subnet, "-a", "-q", "-t", "500"],
            stderr=subprocess.DEVNULL, timeout=15
        ).decode()
        for line in out.splitlines():
            ip = line.strip()
            if ip.startswith(network_prefix):
                found.add(ip)
        if found:
            return found
    except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.CalledProcessError):
        pass

    # 4. ping parallèle en dernier recours
    procs = []
    for i in range(1, 255):
        ip = network_prefix + str(i)
        procs.append((ip, subprocess.Popen(
            ["ping", "-c", "1", "-W", "1", ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )))
    deadline = time.time() + 5
    for ip, p in procs:
        remaining = max(0.05, deadline - time.time())
        try:
            ret = p.wait(timeout=remaining)
            if ret == 0:
                found.add(ip)
        except subprocess.TimeoutExpired:
            p.kill()

    return found


def _get_blocked_ips_set():
    """Retourne l'ensemble des IPs actuellement bloquées (status ACTIVE)."""
    try:
        conn = get_db_connection()
        rows = conn.execute("SELECT ip_address FROM blocked_ips WHERE status='ACTIVE'").fetchall()
        conn.close()
        return {row['ip_address'] for row in rows}
    except Exception:
        return set()


def get_network_devices():
    """Scanne le réseau et retourne TOUTES les machines (ONLINE + récemment OFFLINE).

    - ONLINE  : répondent à l'ARP scan (présentes dans ip neigh)
    - OFFLINE : vues en DB dans les dernières 24h, non présentes dans l'ARP actuel
    - Exclues : IPs bloquées (ont leur propre page) + machines > 24h sans activité

    Résultat mis en cache 30s.
    """
    global _devices_cache, _devices_cache_time
    now_ts = time.time()
    if _devices_cache is not None and (now_ts - _devices_cache_time) < DEVICES_CACHE_TTL:
        return _devices_cache

    devices_dict = {}
    now = datetime.now()
    blocked_ips = _get_blocked_ips_set()

    try:
        # 1. IP locale et préfixe réseau
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        network_prefix = ".".join(local_ip.split(".")[:3]) + "."

        # SIEM lui-même
        devices_dict[local_ip] = {
            "ip": local_ip + " (SIEM)", "ip_raw": local_ip,
            "mac": "Interface Locale", "status": "ONLINE",
            "last": "Maintenant", "class": "neon-green"
        }

        # 2. Sweep actif — récupère les IPs qui répondent
        swept_ips = _ping_sweep(network_prefix)

        # 3a. IPs trouvées par le sweep → ONLINE
        for ip in swept_ips:
            if ip.endswith(".255") or ip in devices_dict or ip in blocked_ips:
                continue
            label = ip + (" (Gateway)" if ip.endswith(".1") else "")
            devices_dict[ip] = {
                "ip": label, "ip_raw": ip,
                "mac": "N/A", "status": "ONLINE",
                "last": "Maintenant", "class": "neon-green"
            }

        # 3b. Enrichir avec la table ARP pour récupérer les MACs
        try:
            output = subprocess.check_output(["ip", "neigh", "show"], timeout=5).decode()
            for line in output.split("\n"):
                parts = line.split()
                if not parts:
                    continue
                ip = parts[0]
                if not ip.startswith(network_prefix) or ip.endswith(".255"):
                    continue
                if ip in blocked_ips:
                    continue
                state = parts[-1] if parts else ""
                if state in ("FAILED", "INCOMPLETE"):
                    continue
                mac = parts[parts.index("lladdr") + 1] if "lladdr" in parts else "N/A"
                if ip in devices_dict:
                    # Enrichir la MAC d'un appareil déjà ONLINE
                    devices_dict[ip]["mac"] = mac
                else:
                    # Machine dans le cache ARP mais pas dans le sweep (voisin récent)
                    label = ip + (" (Gateway)" if ip.endswith(".1") else "")
                    devices_dict[ip] = {
                        "ip": label, "ip_raw": ip,
                        "mac": mac, "status": "ONLINE",
                        "last": "Maintenant", "class": "neon-green"
                    }
        except Exception as e:
            print(f"Erreur lecture ip neigh: {e}")

        # Mettre à jour last_seen en DB pour toutes les machines ONLINE trouvées
        if len(devices_dict) > 1:
            try:
                conn = get_db_connection()
                for ip, dev in devices_dict.items():
                    mac_val = dev.get("mac")
                    mac_val = mac_val if mac_val not in (None, "N/A", "Interface Locale") else None
                    conn.execute('''
                        INSERT INTO devices (ip_address, mac_address, last_seen)
                        VALUES (?, ?, datetime('now'))
                        ON CONFLICT(ip_address) DO UPDATE SET
                            last_seen = datetime('now'),
                            mac_address = COALESCE(?, mac_address)
                    ''', (ip, mac_val, mac_val))
                conn.commit()
                conn.close()
            except Exception as e:
                print(f"Erreur mise à jour DB depuis ARP: {e}")

        # 4. Machines DB vues dans les dernières 24h
        # Règle : last_seen < 5min → ONLINE (vue par Scapy récemment = machine allumée)
        #         last_seen 5min–24h → OFFLINE récente (page /network uniquement)
        conn = get_db_connection()
        rows = conn.execute(
            """SELECT * FROM devices
               WHERE ip_address LIKE ?
                 AND last_seen >= datetime('now', '-24 hours')
               ORDER BY last_seen DESC""",
            (network_prefix + '%',)
        ).fetchall()
        conn.close()

        for row in rows:
            ip = row['ip_address']
            if ip == local_ip or ip.endswith(".255") or ip in blocked_ips:
                continue
            last_seen_str = row['last_seen'][:19]
            last_seen_dt = datetime.strptime(last_seen_str, "%Y-%m-%d %H:%M:%S")
            diff_minutes = (now - last_seen_dt).total_seconds() / 60
            mac = row['mac_address'] if row['mac_address'] else "Inconnu"
            last_time = last_seen_str.split()[1]

            if ip in devices_dict:
                # Déjà ONLINE via ARP — enrichir la MAC si connue en DB
                if row['mac_address']:
                    devices_dict[ip]["mac"] = row['mac_address']
                continue

            if diff_minutes < 5:
                # Vue par Scapy dans les 5 dernières minutes → ONLINE
                devices_dict[ip] = {
                    "ip": ip, "ip_raw": ip,
                    "mac": mac, "status": "ONLINE",
                    "last": last_time, "class": "neon-green"
                }
            else:
                # Absente de l'ARP et > 5min sans activité → OFFLINE récente
                devices_dict[ip] = {
                    "ip": ip, "ip_raw": ip,
                    "mac": mac, "status": "OFFLINE",
                    "last": last_time, "class": "slate-500",
                    "offline_minutes": int(diff_minutes)
                }

    except Exception as e:
        print(f"Erreur détection proactive: {e}")

    result = list(devices_dict.values())[:50]
    _devices_cache = result
    _devices_cache_time = now_ts
    return result

# ... (Reste des routes AUTH inchangées) ...

@dashboard_bp.route('/register', methods=['GET', 'POST'])
def register():
    try:
        conn = get_db_connection()
        user_count = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    except: user_count = 0
    if user_count > 0: return redirect(url_for('dashboard.login'))
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')
        conn = get_db_connection()
        conn.execute('INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)', (username, hashed_pw, datetime.now()))
        conn.commit()
        conn.close()
        return redirect(url_for('dashboard.login'))
    return render_template('register.html')

@dashboard_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated: return redirect(url_for('dashboard.index'))
    try:
        conn = get_db_connection()
        user_count = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    except: user_count = 0
    if user_count == 0: return redirect(url_for('dashboard.register'))
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if user and bcrypt.check_password_hash(user['password_hash'], password):
            login_user(User(user['id'], user['username']))
            return redirect(url_for('dashboard.index'))
        flash("Identifiants incorrects.", "danger")
    return render_template('login.html')

@dashboard_bp.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('dashboard.login'))

def get_network_info(devices=None):
    """Récupère les informations globales du réseau (IP SIEM, sous-réseau, nb machines).
    Accepte une liste de devices déjà chargée pour éviter un double scan.
    """
    try:
        # 1. IP du SIEM
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()

        # 2. Sous-réseau (Basé sur l'IP locale /24 par défaut)
        parts = local_ip.split('.')
        subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

        # 3. Nombre de machines — réutilise la liste déjà chargée si disponible
        if devices is None:
            devices = get_network_devices()
        count = len(devices)

        return {
            "local_ip": local_ip,
            "subnet": subnet,
            "device_count": count
        }
    except:
        return {"local_ip": "127.0.0.1", "subnet": "Inconnu", "device_count": 0}

from src.modules.mitigation import MitigationManager

@dashboard_bp.route('/unblock/<ip>')
@login_required
def unblock(ip):
    try:
        # 1. Appeler le module de mitigation pour retirer la règle réelle
        mitigation = MitigationManager()
        success = mitigation.unblock_ip(ip)
        
        if success:
            # 2. Mettre à jour la base de données
            conn = get_db_connection()
            conn.execute("UPDATE blocked_ips SET status='INACTIVE', unblock_at=datetime('now') WHERE ip_address=?", (ip,))
            conn.commit()
            conn.close()
            flash(f"IP {ip} débloquée avec succès.", "success")
        else:
            flash(f"Erreur lors du déblocage système de {ip}.", "danger")
            
    except Exception as e:
        flash(f"Erreur: {e}", "danger")
        
    return redirect(url_for('dashboard.blocked_ips'))

@dashboard_bp.route('/')
@login_required
def index():
    conn = get_db_connection()
    total_attacks = conn.execute('SELECT COUNT(*) FROM attacks').fetchone()[0]
    active_blocks = conn.execute("SELECT COUNT(*) FROM blocked_ips WHERE status='ACTIVE'").fetchone()[0]
    critical_alerts = conn.execute("SELECT COUNT(*) FROM alert_logs WHERE level='CRITICAL'").fetchone()[0]
    recent_alerts = conn.execute('SELECT * FROM alert_logs ORDER BY timestamp DESC LIMIT 5').fetchall()
    conn.close()
    all_devices = get_network_devices()
    # Dashboard : uniquement les machines actives en ce moment
    online_devices = [d for d in all_devices if d['status'] == 'ONLINE']
    network_info = get_network_info(all_devices)
    return render_template('index.html', total_attacks=total_attacks, active_blocks=active_blocks, critical_alerts=critical_alerts, recent_alerts=recent_alerts, devices=online_devices, network_info=network_info, auto_refresh=30)

PERIOD_MAP = {
    "30min": "-30 minutes",
    "1h":    "-1 hour",
    "24h":   "-24 hours",
    "7d":    "-7 days",
    "30d":   "-30 days",
}

_UNIT_MAP = {"s": "seconds", "min": "minutes", "h": "hours", "d": "days"}

def period_clause(period, col):
    """Retourne la clause WHERE SQLite pour un filtre temporel, ou '' si 'all'.
    Accepte les raccourcis predéfinis ET les valeurs libres : Ns, Nmin, Nh, Nd
    (ex: 15min, 45s, 3h, 14d).
    """
    delta = PERIOD_MAP.get(period)
    if delta:
        return f"WHERE {col} >= datetime('now', '{delta}')"
    m = re.fullmatch(r'(\d{1,6})(s|min|h|d)', period or "")
    if m:
        n, unit = m.group(1), m.group(2)
        return f"WHERE {col} >= datetime('now', '-{n} {_UNIT_MAP[unit]}')"
    return ""

_PAGE_SIZE = 50

def _paginate(rows, page, per_page=_PAGE_SIZE):
    total = len(rows)
    pages = max(1, (total + per_page - 1) // per_page)
    page  = max(1, min(page, pages))
    return rows[(page - 1) * per_page : page * per_page], total, page, pages

@dashboard_bp.route('/attacks')
@login_required
def attacks():
    period = request.args.get("period", "all")
    page   = request.args.get("page", 1, type=int)
    clause = period_clause(period, "timestamp")
    conn = get_db_connection()
    rows = conn.execute(f'SELECT * FROM attacks {clause} ORDER BY timestamp DESC').fetchall()
    conn.close()
    page_rows, total, page, pages = _paginate(rows, page)
    return render_template('attacks.html', attacks=page_rows, period=period,
                           total=total, page=page, pages=pages, per_page=_PAGE_SIZE)

@dashboard_bp.route('/blocked_ips')
@login_required
def blocked_ips():
    period = request.args.get("period", "all")
    page   = request.args.get("page", 1, type=int)
    clause = period_clause(period, "blocked_at")
    conn = get_db_connection()
    rows = conn.execute(f'SELECT * FROM blocked_ips {clause} ORDER BY blocked_at DESC').fetchall()
    conn.close()
    page_rows, total, page, pages = _paginate(rows, page)
    return render_template('blocked_ips.html', blocked_ips=page_rows, period=period,
                           total=total, page=page, pages=pages, per_page=_PAGE_SIZE)

@dashboard_bp.route('/alerts')
@login_required
def alerts():
    period = request.args.get("period", "all")
    page   = request.args.get("page", 1, type=int)
    clause = period_clause(period, "al.timestamp")
    conn = get_db_connection()
    rows = conn.execute(f'''
        SELECT al.id, al.level, al.message, al.timestamp, al.attack_id,
               a.attacker_ip, a.victim_ip, a.victim_port,
               a.syn_count, a.ack_count, a.syn_ack_ratio, a.status AS attack_status
        FROM alert_logs al
        LEFT JOIN attacks a ON al.attack_id = a.id
        {clause} ORDER BY al.timestamp DESC
    ''').fetchall()
    conn.close()
    page_rows, total, page, pages = _paginate(rows, page)
    return render_template('alerts.html', alerts=page_rows, period=period,
                           total=total, page=page, pages=pages, per_page=_PAGE_SIZE)

@dashboard_bp.route('/config', methods=['GET', 'POST'])
@login_required
def config_page():
    config = current_app.config.get('SIEM_CONFIG', {})
    if request.method == 'POST':
        try:
            config["detection"]["interface"] = request.form.get("interface")
            config["detection"]["thresholds"]["syn_count"] = int(request.form.get("syn_count"))
            config["detection"]["thresholds"]["syn_ack_ratio"] = float(request.form.get("syn_ack_ratio"))
            config["mitigation"]["auto_block"] = "auto_block" in request.form
            config["mitigation"]["block_duration"] = int(request.form.get("block_duration"))
            config["mitigation"]["block_type"] = request.form.get("block_type")
            config["notifications"]["email"]["from"] = request.form.get("email_from")
            config["notifications"]["email"]["to"] = [request.form.get("email_to")]
            save_config(config, DEFAULT_CONFIG_FILE)
            current_app.config['SIEM_CONFIG'] = config
            flash("Configuration mise à jour !", "success")
        except Exception as e:
            flash(f"Erreur: {e}", "danger")
    return render_template('config.html', config=config)


@dashboard_bp.route('/network')
@login_required
def network():
    """Page dédiée à l'inventaire réseau complet :
    machines ONLINE + machines vues dans les dernières 24h (OFFLINE récentes).
    Les IPs bloquées sont exclues (elles ont leur propre page /blocked_ips).
    """
    all_devices = get_network_devices()
    online = [d for d in all_devices if d['status'] == 'ONLINE']
    offline = [d for d in all_devices if d['status'] == 'OFFLINE']
    network_info = get_network_info(all_devices)
    return render_template('network.html',
                           online_devices=online,
                           offline_devices=offline,
                           network_info=network_info)


# ── Rapport ──────────────────────────────────────────────────────────────────

def _report_cutoff(period):
    MAP = {"7d": "-7 days", "30d": "-30 days", "90d": "-90 days"}
    delta = MAP.get(period)
    if delta:
        return f"datetime('now', '{delta}')"
    m = re.fullmatch(r'(\d{1,6})(s|min|h|d)', period or "")
    if m:
        n, unit = m.group(1), m.group(2)
        return f"datetime('now', '-{n} {_UNIT_MAP[unit]}')"
    return None


def _rpt_fetch(conn, cutoff, sections):
    where_ts  = f"WHERE timestamp  >= {cutoff}" if cutoff else ""
    where_bat = f"WHERE blocked_at >= {cutoff}" if cutoff else ""

    stats = {}
    if "overview" in sections:
        def q(sql): return conn.execute(sql).fetchone()[0]
        and_cutoff_ts  = f"AND timestamp  >= {cutoff}" if cutoff else ""
        and_cutoff_bat = f"AND blocked_at >= {cutoff}" if cutoff else ""
        stats = {
            "total_attacks":  q(f"SELECT COUNT(*) FROM attacks {where_ts}"),
            "blocked_count":  q(f"SELECT COUNT(*) FROM attacks {where_ts} {'AND' if cutoff else 'WHERE'} status='BLOCKED'" if cutoff else "SELECT COUNT(*) FROM attacks WHERE status='BLOCKED'"),
            "unique_ips":     q(f"SELECT COUNT(DISTINCT attacker_ip) FROM attacks {where_ts}"),
            "total_alerts":   q(f"SELECT COUNT(*) FROM alert_logs {where_ts}"),
            "critical_count": q(f"SELECT COUNT(*) FROM alert_logs {where_ts} {'AND' if cutoff else 'WHERE'} level='CRITICAL'" if cutoff else "SELECT COUNT(*) FROM alert_logs WHERE level='CRITICAL'"),
            "blocked_ips_n":  q(f"SELECT COUNT(*) FROM blocked_ips {where_bat} {'AND' if cutoff else 'WHERE'} status='ACTIVE'" if cutoff else "SELECT COUNT(*) FROM blocked_ips WHERE status='ACTIVE'"),
        }

    top_attackers = []
    if "top" in sections:
        top_attackers = conn.execute(f"""
            SELECT attacker_ip, COUNT(*) as nb, MAX(syn_count), MAX(syn_ack_ratio)
            FROM attacks {where_ts}
            GROUP BY attacker_ip ORDER BY nb DESC LIMIT 10
        """).fetchall()

    attacks = []
    if "attacks" in sections:
        attacks = conn.execute(f"""
            SELECT id, timestamp, attacker_ip, victim_ip, victim_port,
                   syn_count, ack_count, syn_ack_ratio, status
            FROM attacks {where_ts} ORDER BY timestamp DESC LIMIT 50
        """).fetchall()

    blocked = []
    if "blocked" in sections:
        blocked = conn.execute(f"""
            SELECT ip_address, blocked_at, unblock_at, status
            FROM blocked_ips {where_bat} ORDER BY blocked_at DESC
        """).fetchall()

    alert_rows = []
    if "alerts" in sections:
        alert_rows = conn.execute(f"""
            SELECT level, message, timestamp FROM alert_logs {where_ts}
            ORDER BY timestamp DESC LIMIT 50
        """).fetchall()

    return stats, top_attackers, attacks, blocked, alert_rows


def _rpt_build_pdf(stats, top_attackers, attacks, blocked, alert_rows, period_label, sections, now_str):
    FPDF = _FPDF

    # ── palette ──────────────────────────────────────────────────────────────
    C_DARK    = (22,  25,  41)
    C_BRAND   = (99,  102, 241)
    C_RED     = (220, 38,  38)
    C_ORANGE  = (234, 88,  12)
    C_GREEN   = (5,   150, 105)
    C_BLUE    = (37,  99,  235)
    C_WHITE   = (255, 255, 255)
    C_TEXT    = (15,  23,  42)
    C_MUTED   = (100, 116, 139)
    C_ROW     = (255, 255, 255)
    C_ROW_ALT = (241, 245, 249)
    C_TH_BG   = (226, 232, 240)

    def safe(text):
        """Remplace les caractères hors latin-1 par des équivalents ASCII."""
        return (str(text)
                .replace('\u2014', '-').replace('\u2013', '-')
                .replace('\u2019', "'").replace('\u2018', "'")
                .replace('\u201c', '"').replace('\u201d', '"')
                .replace('\u2026', '...')
                .encode('latin-1', errors='replace').decode('latin-1'))

    pdf = FPDF(orientation='L', unit='mm', format='A4')
    pdf.set_auto_page_break(auto=True, margin=12)
    pdf.set_margins(10, 10, 10)

    def new_page():
        pdf.add_page()

    def header_band():
        pdf.set_fill_color(*C_DARK)
        pdf.rect(0, 0, pdf.w, 22, 'F')
        pdf.set_xy(10, 5)
        pdf.set_font('Helvetica', 'B', 15)
        pdf.set_text_color(*C_WHITE)
        pdf.cell(60, 7, 'SynShield SIEM', ln=0)
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(148, 163, 184)
        pdf.cell(100, 7, safe(f'Rapport de securite - {period_label}'), ln=0)
        pdf.set_font('Helvetica', '', 8)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(0, 7, safe(f'Genere le {now_str}'), align='R', ln=1)
        pdf.set_xy(10, 28)

    def section_title(title):
        pdf.ln(4)
        pdf.set_fill_color(*C_BRAND)
        pdf.rect(pdf.get_x(), pdf.get_y(), 3, 6, 'F')
        pdf.set_xy(pdf.get_x() + 6, pdf.get_y())
        pdf.set_font('Helvetica', 'B', 11)
        pdf.set_text_color(*C_TEXT)
        pdf.cell(0, 6, safe(title), ln=1)
        pdf.ln(2)

    def table_header(cols):
        pdf.set_fill_color(*C_TH_BG)
        pdf.set_text_color(*C_MUTED)
        pdf.set_font('Helvetica', 'B', 7)
        for label, w in cols:
            pdf.cell(w, 6, safe(label.upper()), border=0, fill=True, ln=0)
        pdf.ln(6)

    def table_row(values, widths, i, colors=None):
        pdf.set_fill_color(*(C_ROW_ALT if i % 2 else C_ROW))
        pdf.set_font('Helvetica', '', 8)
        for j, (val, w) in enumerate(zip(values, widths)):
            color = colors[j] if colors else C_TEXT
            pdf.set_text_color(*color)
            pdf.cell(w, 5, safe(str(val))[:60], border=0, fill=True, ln=0)
        pdf.ln(5)

    def badge_text(level):
        if level == 'CRITICAL': return ('CRITICAL', C_RED)
        if level == 'WARNING':  return ('WARNING',  C_ORANGE)
        if level == 'BLOCKED':  return ('BLOQUE',   C_RED)
        return ('INFO', C_BLUE)

    W = pdf.w - 20  # usable width

    # ── Page 1 ───────────────────────────────────────────────────────────────
    new_page()
    header_band()

    # Vue d'ensemble
    if 'overview' in sections and stats:
        section_title("Vue d'ensemble")
        card_data = [
            ("Attaques detectees", stats["total_attacks"],  C_BRAND),
            ("Attaques bloquees",  stats["blocked_count"],  C_RED),
            ("IPs sources uniques",stats["unique_ips"],     C_ORANGE),
            ("IPs actif. bloquees",stats["blocked_ips_n"],  C_RED),
            ("Alertes totales",    stats["total_alerts"],   C_BLUE),
            ("Alertes critiques",  stats["critical_count"], C_RED),
        ]
        cw = W / len(card_data)
        x0, y0 = pdf.get_x(), pdf.get_y()
        for k, (label, value, color) in enumerate(card_data):
            cx = x0 + k * cw
            # card border
            pdf.set_fill_color(248, 250, 252)
            pdf.set_draw_color(226, 232, 240)
            pdf.rect(cx, y0, cw - 2, 18, 'FD')
            # value
            pdf.set_xy(cx + 2, y0 + 2)
            pdf.set_font('Helvetica', 'B', 14)
            pdf.set_text_color(*color)
            pdf.cell(cw - 4, 7, str(value), align='C', ln=0)
            # label
            pdf.set_xy(cx + 2, y0 + 10)
            pdf.set_font('Helvetica', '', 6)
            pdf.set_text_color(*C_MUTED)
            pdf.cell(cw - 4, 5, safe(label), align='C', ln=0)
        pdf.set_xy(x0, y0 + 22)

    # Top 10 attaquants
    if 'top' in sections:
        section_title("Top 10 attaquants")
        cols  = [("Adresse IP", 50), ("Nb attaques", 30), ("Max SYN", 30), ("Max ratio", 30)]
        ws    = [c[1] for c in cols]
        table_header(cols)
        if top_attackers:
            for i, r in enumerate(top_attackers):
                table_row(
                    [r[0], r[1], r[2], f"{r[3]:.1f}x"],
                    ws, i,
                    [C_RED, C_TEXT, C_TEXT, C_ORANGE]
                )
        else:
            pdf.set_text_color(*C_MUTED); pdf.set_font('Helvetica','',8)
            pdf.cell(0, 5, "Aucune donnee", ln=1)

    # Attaques
    if 'attacks' in sections:
        section_title("Historique des attaques (50 max)")
        cols = [("ID",10),("Horodatage",38),("Attaquant",35),("Cible",40),("SYN",18),("ACK",18),("Ratio",18),("Statut",22)]
        ws   = [c[1] for c in cols]
        table_header(cols)
        if attacks:
            for i, r in enumerate(attacks):
                bl, bc = badge_text(r[8])
                table_row(
                    [f"#{r[0]}", r[1], r[2], f"{r[3]}:{r[4]}", r[5], r[6], f"{r[7]:.1f}x", bl],
                    ws, i,
                    [C_MUTED, C_MUTED, C_RED, C_TEXT, C_BRAND, C_GREEN, C_ORANGE, bc]
                )
        else:
            pdf.set_text_color(*C_MUTED); pdf.set_font('Helvetica','',8)
            pdf.cell(0, 5, "Aucune attaque", ln=1)

    # IPs bloquees
    if 'blocked' in sections:
        section_title("IPs bloquees")
        cols = [("Adresse IP",55),("Bloquee le",50),("Deblocage prevu",50),("Statut",25)]
        ws   = [c[1] for c in cols]
        table_header(cols)
        if blocked:
            for i, r in enumerate(blocked):
                bl, bc = badge_text(r[3])
                table_row(
                    [r[0], r[1], r[2] or "—", bl],
                    ws, i,
                    [C_RED, C_MUTED, C_MUTED, bc]
                )
        else:
            pdf.set_text_color(*C_MUTED); pdf.set_font('Helvetica','',8)
            pdf.cell(0, 5, "Aucune IP bloquee", ln=1)

    # Alertes
    if 'alerts' in sections:
        section_title("Journal des alertes (50 max)")
        cols = [("Niveau",22),("Message",185),("Horodatage",50)]
        ws   = [c[1] for c in cols]
        table_header(cols)
        if alert_rows:
            for i, r in enumerate(alert_rows):
                bl, bc = badge_text(r[0])
                table_row(
                    [bl, r[1][:110], r[2]],
                    ws, i,
                    [bc, C_TEXT, C_MUTED]
                )
        else:
            pdf.set_text_color(*C_MUTED); pdf.set_font('Helvetica','',8)
            pdf.cell(0, 5, "Aucune alerte", ln=1)

    # ── footer ───────────────────────────────────────────────────────────────
    pdf.set_y(-10)
    pdf.set_font('Helvetica', '', 7)
    pdf.set_text_color(*C_MUTED)
    pdf.cell(0, 5, safe(f'SynShield SIEM - {now_str}'), align='C')

    return pdf.output()


def _badge(value, color):
    return f'<span style="background:{color}20;color:{color};padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid {color}40;">{value}</span>'


def _rpt_build(stats, top_attackers, attacks, blocked, alert_rows, period_label, sections, now_str):
    TH  = "padding:10px 14px;text-align:left;background:#161929;color:#6b7280;font-weight:600;font-size:13px;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid #2a2f45;"
    def td(i): bg = "#1a1f33" if i%2 else "#1e2130"; return f"padding:9px 14px;border-bottom:1px solid #2a2f4560;background:{bg};color:#cbd5e1;"
    def tbl(content): return f'<div style="background:#1e2130;border:1px solid #2a2f45;border-radius:12px;overflow:hidden;overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:14px;">{content}</table></div>'
    def sec(title, icon): return f'<div style="display:flex;align-items:center;gap:10px;margin:32px 0 14px;"><div style="width:4px;height:20px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:2px;"></div><h2 style="font-size:17px;font-weight:700;color:#e2e8f0;margin:0;">{icon} {title}</h2></div>'

    body = ""

    if "overview" in sections and stats:
        cards = "".join([
            f'<div style="background:#1e2130;border:1px solid #2a2f45;border-radius:12px;padding:20px 24px;flex:1;min-width:140px;"><div style="font-size:32px;font-weight:800;color:{c};font-family:monospace;">{v}</div><div style="font-size:14px;color:#6b7280;margin-top:4px;font-weight:500;">{l}</div></div>'
            for v, l, c in [
                (stats["total_attacks"], "Attaques detectees", "#6366f1"),
                (stats["blocked_count"], "Attaques bloquees",  "#ef4444"),
                (stats["unique_ips"],    "IPs sources uniques","#f97316"),
                (stats["blocked_ips_n"],"IPs actuelmt bloquees","#ef4444"),
                (stats["total_alerts"], "Alertes totales",    "#3b82f6"),
                (stats["critical_count"],"Alertes critiques", "#ef4444"),
            ]
        ])
        body += sec("Vue d'ensemble", "&#x1F4CA;") + f'<div style="display:flex;flex-wrap:wrap;gap:12px;">{cards}</div>'

    if "top" in sections:
        rows = "".join(
            f'<tr><td style="{td(i)}"><span style="font-family:monospace;color:#f87171;font-weight:700;">{r[0]}</span></td><td style="{td(i)}">{r[1]}</td><td style="{td(i)}">{r[2]}</td><td style="{td(i)}"><span style="color:#fb923c;font-weight:700;">{r[3]:.1f}x</span></td></tr>'
            for i, r in enumerate(top_attackers)
        ) or f'<tr><td colspan="4" style="{td(0)};text-align:center;color:#4b5563;padding:24px;">Aucune donnee</td></tr>'
        body += sec("Top 10 attaquants", "&#x1F3AF;") + tbl(
            f'<thead><tr>{"".join(f"<th style=\"{TH}\">{h}</th>" for h in ["Adresse IP","Nb attaques","Max SYN","Max ratio"])}</tr></thead><tbody>{rows}</tbody>'
        )

    if "attacks" in sections:
        rows = "".join(
            f'<tr><td style="{td(i)}"><span style="color:#6b7280;font-family:monospace;">#{r[0]}</span></td><td style="{td(i)}"><span style="font-family:monospace;font-size:13px;">{r[1]}</span></td><td style="{td(i)}"><span style="font-family:monospace;color:#f87171;font-weight:700;">{r[2]}</span></td><td style="{td(i)}"><span style="font-family:monospace;">{r[3]}:{r[4]}</span></td><td style="{td(i)}">{r[5]}/<span style="color:#34d399;">{r[6]}</span></td><td style="{td(i)}"><span style="color:#fb923c;font-weight:700;">{r[7]:.1f}x</span></td><td style="{td(i)}">{_badge("Bloque","#ef4444") if r[8]=="BLOCKED" else _badge(r[8],"#f97316")}</td></tr>'
            for i, r in enumerate(attacks)
        ) or f'<tr><td colspan="7" style="{td(0)};text-align:center;color:#4b5563;padding:24px;">Aucune attaque</td></tr>'
        body += sec("Historique des attaques (50 max)", "&#x26A1;") + tbl(
            f'<thead><tr>{"".join(f"<th style=\"{TH}\">{h}</th>" for h in ["ID","Horodatage","Attaquant","Cible","SYN/ACK","Ratio","Statut"])}</tr></thead><tbody>{rows}</tbody>'
        )

    if "blocked" in sections:
        rows = "".join(
            f'<tr><td style="{td(i)}"><span style="font-family:monospace;color:#f87171;font-weight:700;">{r[0]}</span></td><td style="{td(i)}"><span style="font-family:monospace;font-size:13px;">{r[1]}</span></td><td style="{td(i)}"><span style="font-family:monospace;font-size:13px;">{r[2] or "—"}</span></td><td style="{td(i)}">{_badge("Actif","#ef4444") if r[3]=="ACTIVE" else _badge("Termine","#10b981")}</td></tr>'
            for i, r in enumerate(blocked)
        ) or f'<tr><td colspan="4" style="{td(0)};text-align:center;color:#4b5563;padding:24px;">Aucune IP bloquee</td></tr>'
        body += sec("IPs bloquees", "&#x1F6AB;") + tbl(
            f'<thead><tr>{"".join(f"<th style=\"{TH}\">{h}</th>" for h in ["Adresse IP","Bloquee le","Deblocage prevu","Statut"])}</tr></thead><tbody>{rows}</tbody>'
        )

    if "alerts" in sections:
        def lvl_badge(l):
            if l == "CRITICAL": return _badge("Critical", "#ef4444")
            if l == "WARNING":  return _badge("Warning",  "#f97316")
            return _badge("Info", "#3b82f6")
        rows = "".join(
            f'<tr><td style="{td(i)}">{lvl_badge(r[0])}</td><td style="{td(i)}">{r[1]}</td><td style="{td(i)}"><span style="font-family:monospace;font-size:13px;">{r[2]}</span></td></tr>'
            for i, r in enumerate(alert_rows)
        ) or f'<tr><td colspan="3" style="{td(0)};text-align:center;color:#4b5563;padding:24px;">Aucune alerte</td></tr>'
        body += sec("Journal des alertes (50 max)", "&#x1F514;") + tbl(
            f'<thead><tr>{"".join(f"<th style=\"{TH}\">{h}</th>" for h in ["Niveau","Message","Horodatage"])}</tr></thead><tbody>{rows}</tbody>'
        )

    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SynShield — Rapport {now_str}</title></head>
<body style="margin:0;padding:0;background:#0f1117;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#e2e8f0;font-size:18px;font-weight:700;">
<style>body *{font-weight:700 !important;}</style>
<div style="background:linear-gradient(135deg,#1a1f33,#161929);border-bottom:1px solid #2a2f45;padding:28px 40px;">
  <div style="max-width:1100px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
    <div style="display:flex;align-items:center;gap:14px;">
     <div style="width:44px;height:44px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:24px;">&#x1F6E1;</div>
     <div><div style="font-size:22px;font-weight:800;color:#e2e8f0;">SynShield</div>
         <div style="font-size:14px;color:#6b7280;">Rapport de securite — {period_label}</div></div>
    </div>
        <div style="text-align:right;"><div style="font-size:13px;color:#6b7280;">Genere le</div>
            <div style="font-size:15px;font-family:monospace;color:#94a3b8;">{now_str}</div></div>
  </div>
</div>
<div style="max-width:1100px;margin:0 auto;padding:32px 40px 60px;">
{body}
<div style="margin-top:40px;padding-top:20px;border-top:1px solid #2a2f45;text-align:center;color:#374151;font-size:13px;">
  SynShield — Rapport genere le {now_str}
</div>
</div></body></html>"""


@dashboard_bp.route('/report', methods=['GET'])
@login_required
def report():
    return render_template('report.html')


@dashboard_bp.route('/report/generate', methods=['POST'])
@login_required
def report_generate():
    # Période : radio prédéfini OU saisie libre (cp_val + cp_unit)
    period = request.form.get('period', '7d')
    cp_val  = request.form.get('cp_val', '').strip()
    cp_unit = request.form.get('cp_unit', 'min')
    if cp_val and cp_val.isdigit():
        period = f"{cp_val}{cp_unit}"

    sections = request.form.getlist('sections')
    if not sections:
        sections = ['overview', 'top', 'attacks', 'blocked', 'alerts']

    LABELS = {'7d': '7 derniers jours', '30d': '30 derniers jours',
              '90d': '90 derniers jours', 'all': 'Historique complet'}
    _UNIT_LABELS = {'s': 'sec', 'min': 'min', 'h': 'h', 'd': 'j'}
    if cp_val and cp_val.isdigit():
        period_label = f"{cp_val} {_UNIT_LABELS.get(cp_unit, cp_unit)}"
    else:
        period_label = LABELS.get(period, '7 derniers jours')

    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    cutoff  = _report_cutoff(period)

    conn = get_db_connection()
    try:
        stats, top_attackers, attacks, blocked, alert_rows = _rpt_fetch(conn, cutoff, sections)
    finally:
        conn.close()

    pdf_bytes = _rpt_build_pdf(stats, top_attackers, attacks, blocked, alert_rows,
                               period_label, sections, now_str)
    filename = f"synshield_rapport_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

    return Response(
        bytes(pdf_bytes),
        mimetype='application/pdf',
        headers={'Content-Disposition': f'attachment; filename="{filename}"'}
    )


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

_LOG_FILES = {
    "detection":  "detection.log",
    "mitigation": "mitigation.log",
    "alerts":     "alerts.log",
    "errors":     "errors.log",
    "access":     "access.log",
}
_LOG_LINE_RE = re.compile(
    r'^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+\] \[(\w+)\] (.*)$'
)

@dashboard_bp.route('/logs')
@login_required
def logs():
    log_file = request.args.get("file", "detection")
    period   = request.args.get("period", "all")

    if log_file not in _LOG_FILES:
        log_file = "detection"

    path = os.path.join(LOG_DIR, _LOG_FILES[log_file])
    entries = []

    if os.path.exists(path):
        # Cutoff datetime for period filter
        cutoff_dt = None
        delta = PERIOD_MAP.get(period)
        if not delta:
            m = re.fullmatch(r'(\d{1,6})(s|min|h|d)', period or "")
            if m:
                n, unit = m.group(1), m.group(2)
                delta = f"-{n} {_UNIT_MAP[unit]}"
        if delta:
            from datetime import timedelta
            unit_map = {"seconds": "seconds", "minutes": "minutes", "hours": "hours", "days": "days"}
            # Parse delta string like "-30 minutes"
            dm = re.fullmatch(r'-(\d+) (\w+)', delta)
            if dm:
                kwargs = {dm.group(2): int(dm.group(1))}
                cutoff_dt = datetime.now() - timedelta(**kwargs)

        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            lines = []

        # Parse lines (most recent first)
        for line in reversed(lines):
            line = line.rstrip("\n")
            mo = _LOG_LINE_RE.match(line)
            if mo:
                ts_str, level, message = mo.group(1), mo.group(2), mo.group(3)
                if cutoff_dt:
                    try:
                        ts_dt = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                        if ts_dt < cutoff_dt:
                            continue
                    except ValueError:
                        pass
                entries.append({"timestamp": ts_str, "level": level, "message": message})
            elif line.strip() and entries:
                entries[-1]["message"] += " " + line.strip()

    PER_PAGE = 100
    total    = len(entries)
    page     = max(1, request.args.get("page", 1, type=int))
    pages    = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page     = min(page, pages)
    page_entries = entries[(page - 1) * PER_PAGE : page * PER_PAGE]

    return render_template(
        'logs.html',
        entries=page_entries,
        total=total,
        page=page,
        pages=pages,
        per_page=PER_PAGE,
        log_file=log_file,
        log_files=list(_LOG_FILES.keys()),
        period=period,
    )
