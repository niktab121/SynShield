import json
import logging
import os
import platform
import subprocess

def get_default_interface():
    """Automatically detect the best network interface to sniff on."""
    system = platform.system()
    try:
        if system == "Darwin": # macOS
            return "en0"
        elif system == "Linux":
            # Méthode 1 : interface de la route par défaut
            try:
                output = subprocess.check_output(["ip", "route"], stderr=subprocess.DEVNULL).decode()
                for line in output.splitlines():
                    if line.startswith("default"):
                        parts = line.split()
                        if "dev" in parts:
                            return parts[parts.index("dev") + 1]
            except Exception:
                pass
            # Méthode 2 : première interface UP (hors lo)
            try:
                output = subprocess.check_output(["ip", "-o", "link", "show", "up"], stderr=subprocess.DEVNULL).decode()
                for line in output.splitlines():
                    iface = line.split(": ")[1] if ": " in line else ""
                    if iface and iface != "lo":
                        return iface
            except Exception:
                pass
            return "wlan0"
    except:
        return "wlan0"
    return "en0" if system == "Darwin" else "wlan0"

def get_default_gateway():
    """Détecte automatiquement l'IP du gateway par défaut."""
    try:
        result = subprocess.check_output(
            ["ip", "route"], stderr=subprocess.DEVNULL
        ).decode()
        for line in result.splitlines():
            if line.startswith("default"):
                parts = line.split()
                via_idx = parts.index("via") if "via" in parts else -1
                if via_idx != -1:
                    return parts[via_idx + 1]
    except Exception:
        pass
    return None

def load_config(config_path):
    """Load configuration from JSON file."""
    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Config file not found: {config_path}")
    
    with open(config_path, 'r') as f:
        try:
            return json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in config file: {e}")

def save_config(config, config_path):
    """Save configuration to JSON file."""
    with open(config_path, 'w') as f:
        json.dump(config, f, indent=2)

def setup_logging(log_config):
    """Configure logging."""
    logging.basicConfig(
        level=getattr(logging, log_config.get("level", "INFO")),
        format=log_config.get("format", "%(asctime)s - %(name)s - %(levelname)s - %(message)s"),
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(log_config.get("file", "siem.log"))
        ]
    )
