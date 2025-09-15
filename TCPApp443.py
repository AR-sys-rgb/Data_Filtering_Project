from scapy.all import rdpcap, wrpcap,Raw
from scapy.layers.inet import IP,TCP
from scapy.layers.tls.all import TLSClientHello
import SinglePacketsRemove as Sp
# import ssl
# import socket
import re

class Tcpfiltering:
        def __init__(self, input_pcap, captured_path):
                self.input_pcap = input_pcap
                self.captured_file_path = captured_path
                self.total_file_size = 0
                self.max_size = 1_940_000
        def toRemoveSinglePackets(self):

                packets = rdpcap(self.input_pcap)
                TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
                tcp_packets = Sp.SinglePacketsRemoval(TCP_packets)
                self.TCP_non_single_packets = tcp_packets.removeSinglePackets()
                self.total_file_size = sum(len(pkt)for pkt in self.TCP_non_single_packets)
                if self.total_file_size <= self.max_size:
                        print("TCP_non_single_packets :", len(self.TCP_non_single_packets))
                        wrpcap(self.captured_file_path, self.TCP_non_single_packets)
                else:
                        self.toRemove80data()
        def toRemove80data(self):
                self.captured_packets = []
                self.total_file_size = 0
                self.max_size = 1_940_000
                for packet in self.TCP_non_single_packets:
                        self.packet_size = len(packet)
                        if self.packet_size + self.total_file_size > self.max_size:
                                continue

                        if packet.haslayer(TCP) and (packet[TCP].sport == 80 or packet[TCP].dport == 80):
                                        continue
                        self.captured_packets.append(packet)
                        self.total_file_size += self.packet_size

                print(f'"captured_packets :", {len(self.captured_packets)}, {self.total_file_size/1024:.2f}kb')
                if self.total_file_size <= self.max_size:
                        wrpcap(self.captured_file_path, self.captured_packets)
                else:
                        self.toRemovetcpIrrelevantData()
        def toRemovetcpIrrelevantData(self):
                self.total_file_size = 0
                self.max_size = 1_940_000

                self.captured_packets_reduced = []
                app_name = input("Enter app name: ")
                pattern = re.compile(re.escape(app_name), re.IGNORECASE)

                for packet in self.captured_packets:
                        packet_size = len(packet)

                        if self.total_file_size + packet_size > self.max_size:
                                continue
                        if packet.haslayer(TCP) and (packet[TCP].sport == 443 or packet[TCP].dport == 443) and packet.haslayer(TLSClientHello):
                                try:
                                        sni = packet[TLSClientHello].servername
                                        if isinstance(sni,bytes):
                                                hostname = sni.decode()
                                                if not pattern.search(hostname):
                                                        continue
                                except Exception:
                                        continue
                        self.captured_packets_reduced.append(packet)
                        self.total_file_size += packet_size

                        print(f'"captured_packets reduced:", {len(self.captured_packets_reduced)}, {self.total_file_size / 1024:.2f}kb')

                        if self.total_file_size <= self.max_size:
                                wrpcap(self.captured_file_path, self.captured_packets_reduced)
                        else:
                                self.tcpRelevantData()
        def tcpRelevantData(self):
                self.captured_packets443 = []
                self.total_file_size = 0
                self.max_size = 1_940_000

                for packet in self.captured_packets_reduced:
                        self.packet_size = len(packet)
                        if self.total_file_size + self.packet_size > self.max_size:
                                break

                        self.captured_packets443.append(packet)
                        self.total_file_size += self.packet_size

                print(f'"captured_packets443 :", {len(self.captured_packets443)}, {self.total_file_size/1024:.2f}kb')

                wrpcap(self.captured_file_path, self.captured_packets443)

input_pcap_file_path = "C:\\Users\\Gowthami\\Desktop\\Project\\afreecatv\\iphone 7.pcap"
captured_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\afreecatv\\iphone 7 C.pcap"
tcpfiltering = Tcpfiltering(input_pcap_file_path,captured_packets_path)
tcpfiltering.toRemoveSinglePackets()


















