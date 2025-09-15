from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP,TCP
from scapy.layers.tls.handshake import TLSClientHello
import SinglePacketsRemove as Sp
from collections import defaultdict


class Tcpfiltering:
        def __init__(self, input_pcap, captured_path):
                self.input_pcap = input_pcap
                self.captured_file_path = captured_path
        def tcp_packets(self):
                packets = rdpcap(self.input_pcap)
                TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
                tcp_packets = Sp.SinglePacketsRemoval(TCP_packets)
                self.TCP_non_single_packets = tcp_packets.removeSinglePackets()

        def tcpCapturing(self):
                self.flow_pairs = defaultdict(list)
                for packet in self.TCP_non_single_packets:
                        src_ip = packet[IP].src
                        dst_ip = packet[IP].dst

                        src_port = packet[TCP].sport
                        dst_port = packet[TCP].dport

                        ip_pairs = tuple(sorted([(src_ip,src_port),(dst_ip,dst_port)]))
                        self.flow_pairs[ip_pairs].append(packet)
                self.total_file_size = 0
                max_size = 1_940_000
                self.captured_packets = []
                self.port_numbers = []

                for ip_address, packets_list in self.flow_pairs.items():
                        flow_size = sum([len(pkt) for pkt in packets_list])
                        src_port = ip_address[0][1]
                        dst_port = ip_address[1][1]
                        # self.port_numbers.append(src_port)
                        # self.port_numbers.append(dst_port)
                        if flow_size > max_size:
                                continue
                        if self.total_file_size + flow_size > max_size:
                                if 443 in (src_port,dst_port):
                                        continue

                                self.captured_packets.extend(packets_list)
                        self.total_file_size += flow_size

                wrpcap(self.captured_file_path, self.captured_packets)

input_pcap_file_path = "C:\\Users\\Gowthami\\Desktop\\Project\\yandex\\ipad 9.pcap"
captured_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\yandex\\ipad 9 C.pcap"

tcpfiltering = Tcpfiltering(input_pcap_file_path,captured_packets_path)
tcpfiltering.tcp_packets()
tcpfiltering.tcpCapturing()

















