import subprocess
import logging
import platform

class MitigationManager:
    def __init__(self, whitelist=None):
        self.whitelist = whitelist or []
        self.logger = logging.getLogger(__name__)
        self.os_type = platform.system()

    def _persist_rules(self):
        """Persiste les règles iptables via netfilter-persistent pour survie au reboot."""
        result = subprocess.run(
            ["sudo", "netfilter-persistent", "save"],
            capture_output=True
        )
        if result.returncode != 0:
            self.logger.warning("netfilter-persistent indisponible — règles iptables non persistées (perdues au reboot)")

    def block_ip(self, ip_address, protocol="tcp", port=None):
        """Block an IP address using system firewall."""
        if ip_address in self.whitelist:
            self.logger.warning(f"Skipping block for whitelisted IP: {ip_address}")
            return False

        self.logger.info(f"Blocking IP: {ip_address}")

        if self.os_type == "Linux":
            try:
                for chain in ("INPUT", "FORWARD"):
                    check = subprocess.run(
                        ["sudo", "iptables", "-C", chain, "-s", ip_address, "-j", "DROP"],
                        capture_output=True
                    )
                    if check.returncode != 0:
                        subprocess.check_call(["sudo", "iptables", "-I", chain, "-s", ip_address, "-j", "DROP"])
                self._persist_rules()
                return True
            except subprocess.CalledProcessError as e:
                self.logger.error(f"Failed to block IP {ip_address}: {e}")
                return False
        elif self.os_type == "Darwin": # macOS
            try:
                # 1. Enable PF
                subprocess.run(["sudo", "pfctl", "-e"], capture_output=True)
                
                # 2. Add rule directly to the root set if possible, or use a persistent anchor
                # To block EVERYTHING (including ping), we must use 'block quick'
                # We inject a rule into the main ruleset by reloading it with our addition
                rule = "table <synshield_blacklist> persist\nblock drop in quick from <synshield_blacklist> to any\n"
                process = subprocess.Popen(["sudo", "pfctl", "-f", "-"], stdin=subprocess.PIPE, text=True)
                process.communicate(input=rule)

                # 3. Add the specific IP to the table
                result = subprocess.run(["sudo", "pfctl", "-t", "synshield_blacklist", "-T", "add", ip_address], capture_output=True, text=True)
                
                if result.returncode == 0:
                    self.logger.info(f"[REAL] MacOS: {ip_address} is now FULLY BLOCKED (including Ping)")
                    return True
                else:
                    self.logger.error(f"PF Table Error: {result.stderr}")
                    return False
            except Exception as e:
                self.logger.error(f"Failed to block IP {ip_address} on macOS: {e}")
                return False
        else:
            # Mock for Windows
            self.logger.info(f"[MOCK] Executing: firewall-cmd block {ip_address}")
            return True

    def unblock_ip(self, ip_address):
        """Unblock an IP address."""
        self.logger.info(f"Unblocking IP: {ip_address}")

        if self.os_type == "Linux":
            for chain in ("INPUT", "FORWARD"):
                while True:
                    result = subprocess.run(
                        ["sudo", "iptables", "-D", chain, "-s", ip_address, "-j", "DROP"],
                        capture_output=True
                    )
                    if result.returncode != 0:
                        break
            self._persist_rules()
            return True
        elif self.os_type == "Darwin": # macOS
            try:
                # Remove the specific IP from the table
                result = subprocess.run(["sudo", "pfctl", "-a", "com.apple/synshield", "-t", "synshield_blacklist", "-T", "delete", ip_address], capture_output=True, text=True)
                
                if result.returncode == 0:
                    self.logger.info(f"[REAL] MacOS: Removed {ip_address} from PF table <synshield_blacklist>")
                    return True
                else:
                    self.logger.warning(f"PF Warning (Unblock): {result.stderr}")
                    return True
            except Exception as e:
                self.logger.error(f"Failed to unblock IP {ip_address} on macOS: {e}")
                return False
        else:
             self.logger.info(f"[MOCK] Executing: firewall-cmd unblock {ip_address}")
             return True
