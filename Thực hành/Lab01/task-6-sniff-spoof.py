from scapy.all import *

def spoof (pkt):
	# Sniff goi tin ICMP Request (type 8)
	if ICMP in pkt and pkt[ICMP].type == 8:
		# Spoof IP
		ip = IP(src=pkt[IP].dst, dst=pkt[IP].src)
		# Spoof ICMP
		icmp = ICMP(type=0, id=pkt[ICMP].id, seq=pkt[ICMP].seq)
		# Spoof Payload
		if pkt.haslayer(Raw):
			data = pkt[Raw].load
			fake = ip/icmp/data
		else:
			fake = ip/icmp
		send(fake, verbose=0)
sniff(iface='br-48761f0fe4f0', filter='icmp', prn=spoof)
