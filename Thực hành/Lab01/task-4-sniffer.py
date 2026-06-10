from scapy.all import *

def print(pkt):
	pkt.show()

pkt = sniff(iface='br-48761f0fe4f0', filter='icmp or (src host 10.9.0.5 and dst port 23)', prn=print)
