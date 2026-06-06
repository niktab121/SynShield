import sqlite3
import random
import time
from datetime import datetime, timedelta
import os
import sys

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.utils.constants import DB_PATH

def simulate():
    print("🚀 Démarrage de la simulation d'attaque pour le Dashboard...")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    attacker_ips = ["192.168.1.50", "10.0.0.15", "172.16.0.22"]
    
    try:
        for i in range(5):
            ip = random.choice(attacker_ips)
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            syn = random.randint(1000, 5000)
            ack = random.randint(5, 20)
            ratio = syn / ack
            
            print(f"Injecting fake attack from {ip}...")
            
            # 1. Insert Attack
            cursor.execute('''
                INSERT INTO attacks (attacker_ip, victim_ip, victim_port, syn_count, ack_count, 
                syn_ack_ratio, timestamp, status, detection_time, mitigation_time, service_name)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (ip, "192.168.1.100", 80, syn, ack, ratio, now, "BLOCKED", 0.5, 4.2, "HTTP"))
            
            attack_id = cursor.lastrowid
            
            # 2. Insert Blocked IP
            unblock = (datetime.now() + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
            cursor.execute('''
                INSERT INTO blocked_ips (ip_address, blocked_at, unblock_at, status, attack_id)
                VALUES (?, ?, ?, ?, ?)
            ''', (ip, now, unblock, "ACTIVE", attack_id))
            
            # 3. Insert Alert
            cursor.execute('''
                INSERT INTO alert_logs (level, message, timestamp, attack_id)
                VALUES (?, ?, ?, ?)
            ''', ("CRITICAL", f"SYN Flood bloqué: {ip} -> 192.168.1.100:80", now, attack_id))
            
            conn.commit()
            time.sleep(1)
            
        print("✅ Simulation terminée. Rafraîchissez le Dashboard !")
    except Exception as e:
        print(f"Erreur : {e}")
    finally:
        conn.close()

if __name__ == "__main__":
    simulate()
