from scapy.all import rdpcap, wrpcap,Raw
from scapy.layers.inet import IP,TCP
from scapy.layers.tls.all import TLSClientHello
import SinglePacketsRemove as Sp
from collections import defaultdict
import ssl
import socket
import re


class Tcpfiltering:

        def __init__(self, input_pcap, captured_path):
                self.input_pcap = input_pcap
                self.captured_file_path = captured_path
        def toRemoveSinglePackets(self):
                packets = rdpcap(self.input_pcap)
                TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
                tcp_packets = Sp.SinglePacketsRemoval(TCP_packets)
                self.TCP_non_single_packets = tcp_packets.removeSinglePackets()
        def toRemove80data(self):
                self.total_file_size = 0
                self.max_size = 1_940_000
                self.captured_packets443 = []
                for ip_address, packets_list in self.flow_pairs.items():
                        self.src_port = ip_address[0][1]
                        self.dst_port = ip_address[1][1]

                        flow_size = sum([len(pkt) for pkt in packets_list])
                        if flow_size > self.max_size:
                                continue
                        if self.total_file_size + flow_size > self.max_size:
                                if self.src_port == 80 or self.dst_port == 80:
                                        continue
                        self.total_file_size += flow_size
                        self.captured_packets443.extend(packets_list)

        def toRemovetcpIrrelevantData(self):
                self.total_file_size = 0
                self.max_size = 1_940_000
                self.captured_packets = []

                app_name = input("Enter app name: ")
                pattern = re.compile(re.escape(app_name), re.IGNORECASE)
                for packet in self.captured_packets443:
                        if self.total_file_size < self.max_size:
                                if packet.haslayer(TLSClientHello):
                                                SNI_serverName = packet[TLSClientHello].servername
                                                if isinstance(SNI_serverName,bytes):
                                                        hostname = SNI_serverName.decode()
                                                        if pattern.search(hostname):
                                                                packet_length = len(packet)

                                                        if self.total_file_size + packet_length > self.max_size:
                                                                continue
                                                        self.captured_packets.append(packet)
                                                        self.total_file_size += packet_length

                wrpcap(self.captured_file_path, self.captured_packets)

input_pcap_file_path = "C:\\Users\\Gowthami\\Desktop\\Project\\afreecatv\\iphone 7.pcap"
captured_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\afreecatv\\iphone 7.pcap"

tcpfiltering = Tcpfiltering(input_pcap_file_path,captured_packets_path)
tcpfiltering.toRemoveSinglePackets()
tcpfiltering.toRemove80data()
tcpfiltering.tcpCapturing()

















