from scapy.all import rdpcap, wrpcap,Raw
from scapy.layers.inet import IP,TCP
from scapy.layers.tls.all import TLSClientHello
import SinglePacketsRemove as Sp
# from collections import defaultdict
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
                        wrpcap(self.captured_file_path, self.TCP_non_single_packets)
                else:
                        self.toRemove80data()
        def toRemove80data(self):
                for packet in self.TCP_non_single_packets:
                        self.packet_size = len(packet)

                        if self.packet_size > self.max_size:
                                continue

                        if self.total_file_size + self.packet_size > self.max_size:
                                if packet.haslayer(TCP):
                                        if packet[TCP].sport == 80 or packet[TCP].dport == 80:
                                                continue
                        self.captured_packets.append(packet)
                        self.total_file_size += self.packet_size

                        if self.total_file_size > self.max_size:
                                break

                self.total_file_size = sum(len(pkt) for pkt in self.captured_packets)
                if self.total_file_size <= self.max_size:
                        wrpcap(self.captured_file_path, self.captured_packets)
                else:
                        self.toRemovetcpIrrelevantData()
        def toRemovetcpIrrelevantData(self):

                self.captured_packets=[]
                self.total_file_size = sum([len(pkt)for pkt in self.captured_packets])
                if self.total_file_size < self.max_size:
                        wrpcap(self.captured_file_path, self.captured_packets)
                        return

                app_name = input("Enter app name: ")
                pattern = re.compile(re.escape(app_name), re.IGNORECASE)
                for packet in self.captured_packets443:
                        packet_size = len(packet)
                        keep_packet = True
                        if self.total_file_size > self.max_size:
                                if packet.haslayer(TLSClientHello):
                                        try:
                                                self.SNI_serverName = packet[TLSClientHello].servername
                                                if isinstance(self.SNI_serverName,bytes):
                                                        hostname = self.SNI_serverName.decode()
                                                        if not pattern.search(hostname):
                                                                keep_packet = False
                                        except Exception:
                                                continue
                                if keep_packet:
                                        self.captured_packets.append(packet)
                                        self.total_file_size+=packet_size
                                if self.total_file_size <= self.max_size:
                                        break
                                self.captured_packets443 = self.captured_packets
                wrpcap(self.captured_file_path, self.captured_packets443)
        def tcpRelevantData(self):
                self.captured_packets = []
                self.total_file_size=0
                for packet in self.captured_packets443:
                        self.packet_size = len(packet)
                        if self.total_file_size > self.max_size:
                                break
                        else:
                                self.captured_packets.append(packet)
                                self.total_file_size += self.packet_size

                wrpcap(self.captured_file_path, self.captured_packets)

input_pcap_file_path = "C:\\Users\\Gowthami\\Desktop\\Project\\amazon\\ipad mini.pcap"
captured_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\amazon\\ipad mini C.pcap"
tcpfiltering = Tcpfiltering(input_pcap_file_path,captured_packets_path)
tcpfiltering.toRemoveSinglePackets()


















