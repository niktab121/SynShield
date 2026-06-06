"""
Génère le diagramme de classe SynShield en PNG via Pillow.
Usage : python3 docs/uml/generate_class_diagram.py
"""
from PIL import Image, ImageDraw, ImageFont
import os

# ── Palette ──────────────────────────────────────────────────────────────────
BG          = (15,  23,  42)   # #0f172a
BOX_BG      = (30,  41,  59)   # #1e293b
BOX_BORDER  = (56, 189, 248)   # #38bdf8
SEP         = (51,  65,  85)   # separator line
TXT_TITLE   = (248, 250, 252)  # class name
TXT_ATTR    = (148, 163, 184)  # attributes / methods
TXT_MINUS   = (251, 146, 60)   # private (-)
TXT_PLUS    = (74,  222, 128)  # public  (+)
ARROW_COLOR = (100, 116, 139)
ARROW_COMP  = (56,  189, 248)  # composition (filled diamond)
ARROW_DEP   = (148, 163, 184)  # dependency (dashed)

# ── Font ─────────────────────────────────────────────────────────────────────
def load_font(size):
    for path in [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/freefont/FreeMono.ttf",
    ]:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()

FONT_TITLE  = load_font(14)
FONT_BODY   = load_font(12)

PAD = 12
LINE_H = 18
TITLE_H = 28

# ── Class box ────────────────────────────────────────────────────────────────
def measure_box(name, attrs, methods):
    all_lines = attrs + ["──────────"] + methods
    w = max(
        len(name) * 9 + PAD * 2,
        max((len(l) * 7 + PAD * 2) for l in all_lines) if all_lines else 0,
        120
    )
    h = TITLE_H + len(all_lines) * LINE_H + PAD
    return w, h

def draw_box(draw, x, y, name, attrs, methods):
    w, h = measure_box(name, attrs, methods)
    # Background
    draw.rectangle([x, y, x+w, y+h], fill=BOX_BG, outline=BOX_BORDER, width=2)
    # Title
    draw.rectangle([x, y, x+w, y+TITLE_H], fill=(38, 56, 82), outline=BOX_BORDER, width=2)
    tw = draw.textlength(name, font=FONT_TITLE)
    draw.text((x + (w - tw) / 2, y + 6), name, font=FONT_TITLE, fill=TXT_TITLE)
    # Attributes + separator + methods
    cy = y + TITLE_H + 4
    for line in attrs:
        color = TXT_MINUS if line.startswith("-") else TXT_PLUS
        draw.text((x + PAD, cy), line, font=FONT_BODY, fill=color)
        cy += LINE_H
    draw.line([(x+4, cy+2), (x+w-4, cy+2)], fill=SEP, width=1)
    cy += LINE_H
    for line in methods:
        color = TXT_MINUS if line.startswith("-") else TXT_PLUS
        draw.text((x + PAD, cy), line, font=FONT_BODY, fill=color)
        cy += LINE_H
    return x + w // 2, y, x + w // 2, y + h, x, y, x + w, y + h  # cx_top, cy_top, cx_bot, cy_bot, x0,y0,x1,y1

# ── Arrow helpers ─────────────────────────────────────────────────────────────
def arrow_line(draw, x1, y1, x2, y2, color=ARROW_COLOR, dashed=False, width=2):
    if dashed:
        # Simple dashed line
        import math
        dx, dy = x2 - x1, y2 - y1
        length = math.hypot(dx, dy)
        steps = int(length / 10)
        if steps == 0: steps = 1
        for i in range(0, steps, 2):
            sx = x1 + dx * i / steps
            sy = y1 + dy * i / steps
            ex = x1 + dx * min(i+1, steps) / steps
            ey = y1 + dy * min(i+1, steps) / steps
            draw.line([(sx, sy), (ex, ey)], fill=color, width=width)
    else:
        draw.line([(x1, y1), (x2, y2)], fill=color, width=width)
    # Arrowhead
    import math
    dx, dy = x2 - x1, y2 - y1
    length = math.hypot(dx, dy)
    if length == 0: return
    ux, uy = dx / length, dy / length
    arrow_size = 10
    px, py = -uy, ux
    draw.polygon([
        (x2, y2),
        (x2 - ux * arrow_size + px * 5, y2 - uy * arrow_size + py * 5),
        (x2 - ux * arrow_size - px * 5, y2 - uy * arrow_size - py * 5),
    ], fill=color)

def diamond(draw, x, y, color):
    size = 8
    draw.polygon([(x, y-size), (x+size, y), (x, y+size), (x-size, y)], fill=color)

# ── Class definitions ─────────────────────────────────────────────────────────
CLASSES = {
    "Detector": {
        "attrs": [
            "- config : dict",
            "- db : DatabaseManager",
            "- analyzer : TrafficAnalyzer",
            "- mitigation : MitigationManager",
            "- notifier : Notifier",
            "- detector : SynFloodDetector",
            "- capture : PacketCapture",
            "- arp_spoofer : ARPSpoofer",
        ],
        "methods": [
            "+ run()",
            "+ stop()",
        ],
    },
    "PacketCapture": {
        "attrs": [
            "- interface : str",
            "- callback : callable",
            "- skip_monitor : bool",
            "- monitor_iface : str",
            "- stop_event : Event",
        ],
        "methods": [
            "+ start()",
            "+ stop()",
            "- _enable_monitor() : str",
            "- _get_phy() : str",
            "- _capture_loop()",
        ],
    },
    "TrafficAnalyzer": {
        "attrs": [
            "- time_window : int",
            "- stats : dict",
            "- _host_buffer : dict",
        ],
        "methods": [
            "+ process_packet(packet)",
            "+ get_metrics(flow_key) : dict",
            "+ get_syn_recv_count() : int",
            "+ cleanup()",
            "- _record_host(ip, mac)",
            "- _flush_hosts()",
        ],
    },
    "SynFloodDetector": {
        "attrs": [
            "- syn_threshold : int",
            "- ratio_threshold : float",
            "- syn_recv_limit : int",
            "- blocked_ips : set",
        ],
        "methods": [
            "+ detect()",
            "- _handle_attack(...)",
            "- _get_service_name(port) : str",
        ],
    },
    "MitigationManager": {
        "attrs": [
            "- whitelist : list",
            "- os_type : str",
        ],
        "methods": [
            "+ block_ip(ip, protocol, port) : bool",
            "+ unblock_ip(ip) : bool",
        ],
    },
    "DatabaseManager": {
        "attrs": [
            "- db_path : str",
        ],
        "methods": [
            "+ init_db()",
            "+ log_attack(data) : int",
            "+ block_ip(ip, attack_id, duration)",
            "+ is_ip_blocked(ip) : bool",
            "+ log_alert(level, message, attack_id)",
        ],
    },
    "Notifier": {
        "attrs": [
            "- config : dict",
        ],
        "methods": [
            "+ send_alert(attack_data)",
            "+ send_email(subject, body)",
        ],
    },
    "ARPSpoofer": {
        "attrs": [
            "- interface : str",
            "- gateway_ip : str",
            "- siem_mac : str",
            "- _mac_cache : dict",
            "- stop_event : Event",
        ],
        "methods": [
            "+ start()",
            "+ stop()",
            "- _loop()",
            "- _spoof(target_ip, target_mac, spoof_ip)",
            "- _get_targets(prefix) : list",
            "- _enable_ip_forward()",
        ],
    },
}

# ── Layout (x, y positions) ───────────────────────────────────────────────────
# Manual layout for clarity
POSITIONS = {
    "Detector":          (560, 20),
    "PacketCapture":     (20,  320),
    "TrafficAnalyzer":   (280, 320),
    "SynFloodDetector":  (560, 320),
    "MitigationManager": (860, 320),
    "DatabaseManager":   (1100, 320),
    "Notifier":          (1340, 320),
    "ARPSpoofer":        (20,  640),
}

IMG_W = 1620
IMG_H = 980

img = Image.new("RGB", (IMG_W, IMG_H), BG)
draw = ImageDraw.Draw(img)

# Draw title
draw.text((IMG_W//2 - 160, 10), "SynShield — Diagramme de Classe", font=FONT_TITLE, fill=TXT_TITLE)

# ── Compute box sizes ─────────────────────────────────────────────────────────
BOX_INFO = {}
for cname, cdef in CLASSES.items():
    x, y = POSITIONS[cname]
    w, h = measure_box(cname, cdef["attrs"], cdef["methods"])
    BOX_INFO[cname] = {"x": x, "y": y, "w": w, "h": h,
                        "cx": x + w//2, "cy_top": y, "cy_bot": y + h}

# ── Draw composition arrows (Detector → children) ─────────────────────────────
children = ["PacketCapture", "TrafficAnalyzer", "SynFloodDetector",
            "MitigationManager", "DatabaseManager", "Notifier", "ARPSpoofer"]

det = BOX_INFO["Detector"]
for child in children:
    c = BOX_INFO[child]
    # From bottom of Detector to top of child
    x1, y1 = det["cx"], det["cy_bot"]
    x2, y2 = c["cx"], c["cy_top"]
    arrow_line(draw, x1, y1, x2, y2, color=ARROW_COMP, width=2)
    diamond(draw, x1, y1, ARROW_COMP)

# ── Draw usage arrows (SynFloodDetector → TrafficAnalyzer etc.) ──────────────
sfd = BOX_INFO["SynFloodDetector"]
for target in ["TrafficAnalyzer", "MitigationManager", "DatabaseManager", "Notifier"]:
    t = BOX_INFO[target]
    if t["cx"] < sfd["cx"]:
        x1, y1 = sfd["x"], sfd["cy_top"] + 20
        x2, y2 = t["x"] + t["w"], t["cy_top"] + 20
    else:
        x1, y1 = sfd["x"] + sfd["w"], sfd["cy_top"] + 20
        x2, y2 = t["x"], t["cy_top"] + 20
    arrow_line(draw, x1, y1, x2, y2, color=ARROW_DEP, dashed=True, width=1)

# PacketCapture ..> TrafficAnalyzer
pc = BOX_INFO["PacketCapture"]
ta = BOX_INFO["TrafficAnalyzer"]
arrow_line(draw, pc["x"] + pc["w"], pc["cy_top"] + 30,
           ta["x"], ta["cy_top"] + 30, color=ARROW_DEP, dashed=True, width=1)

# ── Draw class boxes (on top of arrows) ──────────────────────────────────────
for cname, cdef in CLASSES.items():
    x, y = POSITIONS[cname]
    draw_box(draw, x, y, cname, cdef["attrs"], cdef["methods"])

# ── Legend ────────────────────────────────────────────────────────────────────
lx, ly = 20, IMG_H - 80
draw.text((lx, ly), "Légende :", font=FONT_TITLE, fill=TXT_TITLE)
diamond(draw, lx + 20, ly + 30, ARROW_COMP)
draw.line([(lx + 30, ly + 30), (lx + 80, ly + 30)], fill=ARROW_COMP, width=2)
draw.text((lx + 85, ly + 22), "Composition", font=FONT_BODY, fill=TXT_ATTR)
arrow_line(draw, lx + 20, ly + 55, lx + 80, ly + 55, color=ARROW_DEP, dashed=True, width=1)
draw.text((lx + 85, ly + 48), "Dépendance / Utilisation", font=FONT_BODY, fill=TXT_ATTR)

# ── Save ──────────────────────────────────────────────────────────────────────
out = "docs/uml/images/DiagrammeClasse.png"
img.save(out)
print(f"Diagramme sauvegardé : {out}")
