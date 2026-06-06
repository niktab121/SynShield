import time
import sys
import logging
from src.utils.helpers import load_config, setup_logging, get_default_interface, get_default_gateway
from src.utils.constants import DEFAULT_CONFIG_FILE
from src.modules.database import DatabaseManager
from src.modules.capture import PacketCapture
from src.modules.analysis import TrafficAnalyzer
from src.modules.detection import SynFloodDetector
from src.modules.mitigation import MitigationManager
from src.modules.notifier import Notifier
from src.modules.arp_spoof import ARPSpoofer


class Detector:
    def __init__(self, config_path=DEFAULT_CONFIG_FILE):
        self.config = load_config(config_path)
        setup_logging(self.config.get("logging", {}))
        self.logger = logging.getLogger("SynShield.Detector")

        self.db = DatabaseManager(self.config["database"]["path"])
        self.analyzer = TrafficAnalyzer(
            time_window=self.config["detection"]["thresholds"]["time_window"]
        )
        self.mitigation = MitigationManager(whitelist=[])
        self.notifier = Notifier(self.config["notifications"])
        self.detector = SynFloodDetector(
            self.config["detection"], self.analyzer, self.mitigation, self.db, self.notifier
        )

        interface = get_default_interface()
        self.logger.info(f"Auto-detected interface: {interface}")

        # ARP spoofing — activé si gateway_ip défini dans la config
        self.arp_spoofer = None
        arp_cfg = self.config.get("arp_spoof", {})
        if arp_cfg.get("enabled", False):
            gateway = arp_cfg.get("gateway_ip", "").strip()
            if not gateway:
                # Auto-détection si gateway_ip est vide dans la config
                gateway = get_default_gateway()
                if gateway:
                    self.logger.info(f"Gateway auto-détecté : {gateway}")
                else:
                    self.logger.warning("Impossible de détecter le gateway — ARP spoof désactivé.")
            if gateway:
                self.arp_spoofer = ARPSpoofer(interface, gateway)

        # Injecter arp_spoofer dans le détecteur (pour le deauth WiFi)
        self.detector.arp_spoofer = self.arp_spoofer

        # Si ARP spoof actif : capturer sur l'interface normale (trafic arrive déchiffré)
        # Si ARP spoof inactif : tenter le mode monitor pour voir tout le WiFi
        self.capture = PacketCapture(
            interface,
            self.analyzer.process_packet,
            skip_monitor=self.arp_spoofer is not None
        )

    # -------------------------------------------------------------------------
    # CONFIGURATION ARP SPOOF — à mettre à jour si le réseau change
    # -------------------------------------------------------------------------
    # Dans config/config.default.json, section "arp_spoof" :
    #
    #   "arp_spoof": {
    #       "enabled": true,
    #       "gateway_ip": "192.168.100.1"   ← IP du routeur/gateway
    #   }
    #
    # Pour trouver le gateway du réseau courant :
    #   Linux   : ip route | grep default
    #   Windows : route print | findstr "0.0.0.0"
    #   macOS   : netstat -rn | grep default
    #
    # Exemples courants :
    #   192.168.1.1    — box classique (Free, SFR, Orange...)
    #   192.168.100.1  — réseau lab actuel
    #   10.0.0.1       — réseau entreprise typique
    # -------------------------------------------------------------------------

    def run(self):
        if self.arp_spoofer:
            self.logger.info("Mode MITM : ARP spoofing activé — tout le trafic réseau sera intercepté.")
            self.arp_spoofer.start()

        self.capture.start()
        self.logger.info("Monitoring started. Observing ALL network traffic...")
        self.logger.info("Press Ctrl+C to stop.")

        try:
            while True:
                self.detector.detect()
                self.analyzer.cleanup()
                self._watchdog_arp()
                time.sleep(1)
        except KeyboardInterrupt:
            self.logger.info("\nStopping SynShield...")
        except Exception as e:
            self.logger.error(f"Critical error: {e}", exc_info=True)
        finally:
            self.capture.stop()
            if self.arp_spoofer:
                self.arp_spoofer.stop()

    def _watchdog_arp(self):
        """Redémarre le thread ARPSpoofer s'il s'est arrêté inopinément.
        Synchronise aussi les IPs bloquées depuis la DB (le dashboard peut en débloquer).
        """
        if not self.arp_spoofer:
            return
        if not self.arp_spoofer.thread or not self.arp_spoofer.thread.is_alive():
            self.logger.warning("ARPSpoofer thread mort — redémarrage automatique...")
            self.arp_spoofer.start()
            self.logger.info("ARPSpoofer redémarré.")

        # Sync les IPs bloquées : ajoute les nouvelles, retire les débloquées
        active_ips = self.db.get_active_blocked_ips()
        with self.arp_spoofer._blocked_ips_lock:
            self.arp_spoofer._blocked_ips = active_ips

    def stop(self):
        self.capture.stop()
        if self.arp_spoofer:
            self.arp_spoofer.stop()
