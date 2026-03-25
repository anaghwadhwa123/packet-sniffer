from scapy.all import sniff, IP, TCP, Raw

def analyze_packet(packet):
    if packet.haslayer(IP):
        # Tracking Source and Destination IPs
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        
        if packet.haslayer(TCP):
            # Focus on unencrypted HTTP (Port 80)
            if packet[TCP].dport == 80 or packet[TCP].sport == 80:
                print(f"[!] HTTP Traffic: {ip_src} -> {ip_dst}")
                
                # Check for clear-text sensitive data
                if packet.haslayer(Raw):
                    load = packet[Raw].load.decode(errors='ignore')
                    if any(key in load.lower() for key in ["user", "pass", "login"]):
                        print(f"    [ALERT] Potential credentials found: {load[:50]}")

print("[*] Sniffer active... Press Ctrl+C to stop.")
sniff(prn=analyze_packet, store=0)