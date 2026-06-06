"""
Test rapide de l'envoi d'email SMTP.
Usage : python scripts/maintenance/test_smtp.py
"""
import sys
import os
import logging

logging.basicConfig(level=logging.DEBUG, format="%(levelname)s - %(message)s")

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from src.utils.helpers import load_config
from src.modules.notifier import Notifier
from datetime import datetime

config = load_config("config/config.default.json")
notifier = Notifier(config["notifications"])

attack_data = {
    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    "attacker_ip": "192.168.100.99",
    "victim_ip": "192.168.100.1",
    "victim_port": 80,
    "syn_count": 9999,
    "syn_ack_ratio": 99.9,
}

print("Envoi de l'email de test...")
notifier.send_alert(attack_data)
print("Fait. Vérifie ta boîte tohiboke5@gmail.com")
