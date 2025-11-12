from scapy.layers.inet import IP,TCP,UDP
from collections import defaultdict

class SinglePacketsRemoval:
    def __init__(self,packets):
        self.packets = packets

    def removeSinglePackets(self):
        ip_port_pairs = defaultdict(list)

        for pkt in self.packets:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            if pkt.haslayer(TCP):
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
            elif pkt.haslayer(UDP):
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
            else:
                continue
            ip_pairs = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
            ip_port_pairs[ip_pairs].append(pkt)

        non_single_packets = []
        for index, pkt_list in ip_port_pairs.items():
            if len(pkt_list) >= 10:
                non_single_packets.extend(pkt_list)
        return non_single_packets
