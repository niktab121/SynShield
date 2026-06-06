import logging
import subprocess
import time
from datetime import datetime
from src.utils.constants import STATUS_DETECTED, STATUS_BLOCKED, LEVEL_CRITICAL

class SynFloodDetector:
    def __init__(self, config, analyzer, mitigation, database, notifier, arp_spoofer=None):
        self.config = config
        self.analyzer = analyzer
        self.mitigation = mitigation
        self.database = database
        self.notifier = notifier
        self.arp_spoofer = arp_spoofer  # injecté après init si besoin
        self.logger = logging.getLogger(__name__)

        self.thresholds = config.get("thresholds", {})
        self.syn_threshold = self.thresholds.get("syn_count", 100)
        self.ratio_threshold = self.thresholds.get("syn_ack_ratio", 5.0)
        self.syn_recv_limit = self.thresholds.get("syn_recv_limit", 200)

        # Cache for blocked IPs to avoid redundant DB/iptables calls
        self.blocked_ips = set()

    @staticmethod
    def _is_private(ip):
        return (
            ip.startswith("10.") or
            ip.startswith("192.168.") or
            (ip.startswith("172.") and 16 <= int(ip.split(".")[1]) <= 31)
        )

    def detect(self):
        """Main detection loop called periodically."""
        syn_recv_count = self.analyzer.get_syn_recv_count()
        is_system_saturated = syn_recv_count > self.syn_recv_limit

        # Iterate over flows (src_ip, dst_ip, dst_port)
        flow_keys = self.analyzer.get_flow_keys()

        for flow in flow_keys:
            attacker_ip, victim_ip, victim_port = flow

            # Ignorer les flux vers des IPs publiques (trafic internet légitime)
            if not self._is_private(victim_ip):
                continue

            if attacker_ip in self.blocked_ips:
                # Check if it was unblocked from the dashboard
                if not self.database.is_ip_blocked(attacker_ip):
                    self.blocked_ips.discard(attacker_ip)
                else:
                    continue

            metrics = self.analyzer.get_metrics(flow)
            if not metrics:
                continue

            # Apply Rules
            rule1 = metrics["syn_count"] > self.syn_threshold
            rule2 = metrics["syn_ack_ratio"] > self.ratio_threshold
            rule3 = is_system_saturated

            is_attack = False
            confidence = 0.0

            if rule1 and rule2: # Most common detection
                is_attack = True
                confidence = 0.95 if rule3 else 0.85
            elif rule1 and rule3: # Volume + local saturation
                is_attack = True
                confidence = 0.90

            if is_attack:
                self._handle_attack(attacker_ip, victim_ip, victim_port, metrics, confidence)

    def _handle_attack(self, attacker_ip, victim_ip, victim_port, metrics, confidence):
        self.logger.info(f"🚨 SYN FLOOD DETECTED: {attacker_ip} -> {victim_ip}:{victim_port}")
        
        # 1. Mitigation
        start_mitigation = time.time()
        success = self.mitigation.block_ip(attacker_ip)
        mitigation_time = time.time() - start_mitigation

        status = STATUS_BLOCKED if success else STATUS_DETECTED

        # 2. Log to DB
        attack_data = {
            "attacker_ip": attacker_ip,
            "victim_ip": victim_ip,
            "victim_port": victim_port,
            "syn_count": metrics["syn_count"],
            "ack_count": metrics["ack_count"],
            "syn_ack_ratio": metrics["syn_ack_ratio"],
            "status": status,
            "detection_time": 1.0, # Approximate
            "mitigation_time": mitigation_time,
            "service_name": self._get_service_name(victim_port),
            "timestamp": datetime.now()
        }
        
        attack_id = self.database.log_attack(attack_data)

        if success:
            self.database.block_ip(attacker_ip, attack_id)
            self.blocked_ips.add(attacker_ip)
            if self.arp_spoofer:
                self.arp_spoofer.add_blocked_ip(attacker_ip)
            self.notifier.send_alert(attack_data)
            self.database.log_alert(LEVEL_CRITICAL, f"SYN Flood bloqué: {attacker_ip} -> {victim_ip}:{victim_port}", attack_id)
            self._deauth_attacker(attacker_ip)

    def _deauth_attacker(self, attacker_ip):
        """Envoie des trames WiFi deauth pour déconnecter l'attaquant du réseau.
        Nécessite : aireplay-ng installé + deauth_enabled: true dans config.
        """
        arp_cfg = self.config.get("arp_spoof", {})
        if not arp_cfg.get("deauth_enabled", False):
            return
        if not self.arp_spoofer:
            return

        gateway_mac  = self.arp_spoofer._mac_cache.get(self.arp_spoofer.gateway_ip)
        attacker_mac = self.arp_spoofer._mac_cache.get(attacker_ip)
        interface    = self.arp_spoofer.interface

        if not gateway_mac or not attacker_mac:
            self.logger.warning(f"Deauth ignoré pour {attacker_ip} — MAC introuvable en cache")
            return

        try:
            subprocess.run(
                ["aireplay-ng", "--deauth", "10",
                 "-a", gateway_mac,
                 "-c", attacker_mac,
                 interface],
                timeout=15,
                capture_output=True
            )
            self.logger.info(f"Deauth WiFi envoyé : {attacker_ip} ({attacker_mac}) éjecté du réseau")
        except FileNotFoundError:
            self.logger.warning("aireplay-ng introuvable — installez aircrack-ng : sudo apt install aircrack-ng")
        except subprocess.TimeoutExpired:
            self.logger.warning(f"Deauth timeout pour {attacker_ip}")
        except Exception as e:
            self.logger.warning(f"Deauth échoué pour {attacker_ip} : {e}")

    def _get_service_name(self, port):
        mapping = {80: "HTTP", 443: "HTTPS", 22: "SSH", 3306: "MySQL", 53: "DNS"}
        return mapping.get(port, "Other")
