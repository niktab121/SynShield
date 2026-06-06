import time
import logging
import sqlite3
import threading
from collections import defaultdict
from scapy.all import TCP, IP, Ether
from src.utils.constants import DB_PATH

class TrafficAnalyzer:
    def __init__(self, time_window=10):
        self.time_window = time_window
        self.stats = defaultdict(lambda: {
            "syn_count": 0, "ack_count": 0,
            "start_time": time.time(), "last_seen": time.time()
        })
        self._stats_lock = threading.Lock()
        self.logger = logging.getLogger(__name__)
        # Buffer pour les écritures DB — flush 1x/sec au lieu de par paquet
        self._host_buffer = {}  # {ip: mac_or_None}

    def process_packet(self, packet):
        """Extract metadata, update counters, and discover hosts.
        Fonctionne en mode normal (Ethernet) ET en mode monitor (802.11).
        Scapy remonte le layer IP automatiquement dans les deux cas via haslayer().
        """
        if not packet.haslayer(IP) or not packet.haslayer(TCP):
            return

        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        port_dst = packet[TCP].dport
        
        # 1. Host Discovery : source ET destination si IP privée
        mac_src = packet[Ether].src if packet.haslayer(Ether) else None
        self._record_host(ip_src, mac_src)
        self._record_host(ip_dst, None)
        
        # 2. Stats update
        flow_key = (ip_src, ip_dst, port_dst)
        flags = packet[TCP].flags
        current_time = time.time()
        
        with self._stats_lock:
            if current_time - self.stats[flow_key]["start_time"] > self.time_window:
                 self.stats[flow_key] = {
                    "syn_count": 0, "ack_count": 0,
                    "start_time": current_time, "last_seen": current_time
                }

            self.stats[flow_key]["last_seen"] = current_time
            if flags & 0x02: self.stats[flow_key]["syn_count"] += 1
            if flags & 0x10: self.stats[flow_key]["ack_count"] += 1

    def _record_host(self, ip, mac=None):
        """Bufferise les hôtes en mémoire — flush vers SQLite 1x/sec dans cleanup()."""
        if ip.startswith("224.") or ip.startswith("239.") or ip.endswith(".255") or ip == "255.255.255.255":
            return
        is_private = (
            ip.startswith("192.168.") or
            ip.startswith("10.") or
            (ip.startswith("172.") and 16 <= int(ip.split(".")[1]) <= 31)
        )
        if not is_private:
            return
        # On garde la MAC si on en a déjà une pour cet IP
        if mac or ip not in self._host_buffer:
            self._host_buffer[ip] = mac

    def _flush_hosts(self):
        """Écrit le buffer d'hôtes en DB en une seule transaction."""
        if not self._host_buffer:
            return
        buffer, self._host_buffer = self._host_buffer, {}
        try:
            conn = sqlite3.connect(DB_PATH)
            conn.executemany('''
                INSERT INTO devices (ip_address, mac_address, last_seen)
                VALUES (?, ?, datetime('now'))
                ON CONFLICT(ip_address) DO UPDATE SET
                    last_seen = datetime('now'),
                    mac_address = COALESCE(excluded.mac_address, mac_address)
            ''', [(ip, mac) for ip, mac in buffer.items()])
            conn.commit()
            conn.close()
        except Exception as e:
            self.logger.error(f"Error flushing hosts to DB: {e}")

    def get_metrics(self, flow_key):
        with self._stats_lock:
            data = self.stats.get(flow_key)
        if not data: return None
        syn, ack = data["syn_count"], data["ack_count"]
        return {"syn_count": syn, "ack_count": ack, "syn_ack_ratio": syn/ack if ack > 0 else float(syn), "last_seen": data["last_seen"]}

    def get_flow_keys(self):
        with self._stats_lock:
            return list(self.stats.keys())

    def get_syn_recv_count(self):
        try:
            with open("/proc/net/tcp", "r") as f: return f.read().count(" 03 ")
        except: return 0
    
    def cleanup(self):
        current_time = time.time()
        with self._stats_lock:
            to_remove = [k for k, v in self.stats.items() if current_time - v["last_seen"] > self.time_window * 2]
            for k in to_remove:
                del self.stats[k]
        self._flush_hosts()
