from scapy.all import *

def print_pkt(pkt):
	pkt.show()
	
pkt = sniff(iface='br-50d07bb14bf7', filter='icmp', prn=print_pkt)
