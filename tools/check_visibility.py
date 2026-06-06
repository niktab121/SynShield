from scapy.all import sniff, IP, TCP
import os

def packet_callback(packet):
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        print(f"DEBUG: [Paquet détecté] {src} -> {dst}")

print("🔍 Vérification de la visibilité réseau...")
print("Instructions : Lancez un ping ou naviguez sur le web depuis une AUTRE machine.")
print("Si vous voyez des IPs autres que la vôtre s'afficher, SynShield verra les attaques entre machines.")
print("-" * 50)

try:
    # On écoute 10 paquets pour tester
    sniff(filter="ip", prn=packet_callback, count=10, store=0)
except Exception as e:
    print(f"Erreur : {e}")
    print("Essayez avec 'sudo python3 tools/check_visibility.py'")
