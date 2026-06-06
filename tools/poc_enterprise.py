from scapy.all import IP, TCP, send
import time
import sys

def simulate_enterprise_attack(target_ip, attacker_ip):
    print(f"🔥 SIMULATION D'ATTAQUE RÉSEAU : {attacker_ip} -> {target_ip}")
    print("Envoi de 150 paquets SYN pour déclencher SynShield...")
    
    # On crée une rafale de paquets SYN
    # IP source et destination sont "spoofées" (fictives)
    for i in range(150):
        packet = IP(src=attacker_ip, dst=target_ip) / TCP(sport=12345, dport=80, flags="S")
        send(packet, verbose=False)
        if i % 10 == 0:
            print(f"Paquets envoyés : {i}")
    
    print("✅ Attaque envoyée ! Vérifiez le Dashboard SynShield.")

if __name__ == "__main__":
    # On simule une attaque entre deux machines qui ne sont pas le SIEM
    # Attaquant : 1.1.1.1
    # Victime   : 2.2.2.2 (ou l'IP d'une machine réelle sur votre réseau)
    simulate_enterprise_attack("2.2.2.2", "1.1.1.1")
