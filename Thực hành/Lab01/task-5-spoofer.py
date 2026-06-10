#!/usr/bin/env python3
from scapy.all import *

print("Dang gui goi tin gia mao ...")

ip = IP(src="1.2.3.4", dst="10.9.0.5")

icmp = ICMP()
pkt = ip/icmp
send(pkt)
