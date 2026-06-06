import logging
import subprocess
import threading
from scapy.all import sniff, TCP, IP

class PacketCapture:
    def __init__(self, interface, callback, skip_monitor=False):
        self.interface = interface
        self.callback = callback
        self.skip_monitor = skip_monitor
        self.stop_event = threading.Event()
        self.thread = None
        self.monitor_iface = None
        self.logger = logging.getLogger(__name__)

    def _get_phy(self):
        """Retourne le nom du PHY associé à l'interface (ex: phy0)."""
        try:
            phy_path = f"/sys/class/net/{self.interface}/phy80211/name"
            with open(phy_path) as f:
                return f.read().strip()
        except Exception:
            return None

    def _enable_monitor(self):
        """Crée une interface monitor virtuelle (mon0) sans couper le WiFi.

        Utilise le PHY directement (phy0) au lieu de l'interface managed (wlp1s0)
        pour éviter l'erreur exit 255 quand l'interface est déjà connectée.
        """
        mon = "mon0"
        phy = self._get_phy()
        if not phy:
            self.logger.warning("Impossible de déterminer le PHY — capture normale.")
            return None
        try:
            # Supprimer si elle existe déjà
            subprocess.run(["iw", "dev", mon, "del"], stderr=subprocess.DEVNULL)
            # Créer via le PHY directement (fonctionne même si wlp1s0 est connecté)
            subprocess.run(
                ["iw", "phy", phy, "interface", "add", mon, "type", "monitor"],
                check=True, stderr=subprocess.DEVNULL
            )
            subprocess.run(["ip", "link", "set", mon, "up"],
                           check=True, stderr=subprocess.DEVNULL)
            self.logger.info(f"Interface monitor '{mon}' créée sur '{phy}' (WiFi connecté préservé)")
            return mon
        except Exception as e:
            self.logger.warning(f"Impossible d'activer le mode monitor: {e} — capture normale.")
            return None

    def _disable_monitor(self):
        """Supprime l'interface monitor."""
        if self.monitor_iface:
            try:
                subprocess.run(["ip", "link", "set", self.monitor_iface, "down"],
                               stderr=subprocess.DEVNULL)
                subprocess.run(["iw", "dev", self.monitor_iface, "del"],
                               stderr=subprocess.DEVNULL)
                self.logger.info(f"Interface monitor '{self.monitor_iface}' supprimée.")
            except Exception:
                pass

    def start(self):
        """Start packet capturing in a separate thread."""
        if self.thread and self.thread.is_alive():
            self.logger.warning("Capture already running.")
            return

        # Mode monitor uniquement si ARP spoof inactif
        # (ARP spoof = trafic arrive déchiffré sur wlp1s0 → monitor inutile et conflictuel)
        self.monitor_iface = None if self.skip_monitor else self._enable_monitor()
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.thread.start()
        capture_iface = self.monitor_iface or self.interface
        self.logger.info(f"Capture démarrée sur '{capture_iface}' "
                         f"({'mode monitor — tout le réseau WiFi' if self.monitor_iface else 'mode normal'})")

    def stop(self):
        """Stop packet capturing."""
        if self.thread and self.thread.is_alive():
            self.stop_event.set()
            self.thread.join(timeout=2)
            self.logger.info("Capture arrêtée.")
        self._disable_monitor()

    def _capture_loop(self):
        """Main capture loop."""
        iface = self.monitor_iface or self.interface
        # En mode monitor (802.11), le BPF "tcp" ne matche pas les trames WiFi brutes.
        # On laisse tout passer et on filtre via haslayer() dans process_packet.
        bpf_filter = "" if self.monitor_iface else "tcp"
        try:
            sniff(
                iface=iface,
                prn=self.callback,
                filter=bpf_filter,
                store=0,
                stop_filter=lambda x: self.stop_event.is_set()
            )
        except Exception as e:
            self.logger.error(f"Erreur capture sur '{iface}': {e}")
            #self.logger.error(f"Erreur capture sur '{self.interface}': {e}")
