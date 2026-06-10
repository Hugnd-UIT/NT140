import scapy.all as scapy
import codecs

malicious_signatures = [
    'uname', 'passwd', 'echo',       # Lỗi Command Injection
    'asf-mp4.asf',                   # Lỗi Authentication Bypass
    'md/lums.cgi', '00000000',       # Lỗi Info Leak
    'DESCRIBE'                       # Lỗi RTSP Bypass
]

def analyze_pcap(file_path):
    suspicious_traffic = []
    packets = scapy.rdpcap(file_path)
    
    for pkt in packets:
        if pkt.haslayer(scapy.Raw) and pkt.haslayer(scapy.IP):
            raw_str = pkt[scapy.Raw].load.decode('utf-8', errors='ignore')
            try:
                decoded_data = codecs.decode(raw_str, 'unicode_escape')
            except UnicodeDecodeError:
                decoded_data = raw_str
            for sig in malicious_signatures:
                if sig in decoded_data:
                    alert = {
                        'attacker_ip': pkt[scapy.IP].src,
                        'victim_ip': pkt[scapy.IP].dst,
                        'content': decoded_data
                    }
                    suspicious_traffic.append(alert)
                    break 
    return suspicious_traffic

def main():
    print("[*] Running...")
    results = analyze_pcap('attack.pcap')
    
    with open('result.txt', 'w', encoding='utf-8') as f:
        for item in results:
            f.write(f"IP Src: {item['attacker_ip']}\n")
            f.write(f"IP Dst: {item['victim_ip']}\n")
            f.write(f"Payload: {item['content']}...\n")
            f.write("-" * 50 + "\n")
            
    print(f"[+] Finish!")

if __name__ == '__main__':
    main()
