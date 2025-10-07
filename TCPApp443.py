from scapy.all import rdpcap, wrpcap,Raw
from scapy.layers.inet import IP,TCP
from scapy.layers.tls.all import TLSClientHello
import SinglePacketsRemove as Sp
from collections import defaultdict
import re
from pathlib import Path


class Tcpfiltering:
        def __init__(self, input_pcap, captured_path,filtered_path):
                self.input_pcap = input_pcap
                self.captured_file_path = captured_path
                self.filtered_file = filtered_path
                self.flow_pairs = defaultdict(list)
                self.total_file_size = 0
                self.capture_packets = []
                self.filtering_complete = False
                appName = input("Enter the app name: ")
                self.pattern = re.compile(appName, re.IGNORECASE)

        def process_packets_to_flows(self):
                        packets = rdpcap(self.input_pcap)
                        TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
                        TCP_non_single_packets = Sp.SinglePacketsRemoval(TCP_packets).removeSinglePackets()
                        for packet in TCP_non_single_packets:
                                src_ip = packet[IP].src
                                dst_ip = packet[IP].dst
                                if packet.haslayer(TCP):
                                        src_port = packet[TCP].sport
                                        dst_port = packet[TCP].dport
                                else:
                                        continue
                                ip_port_pairs = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
                                self.flow_pairs[ip_port_pairs].append(packet)

        def capture_flows(self):
                min_flow_size = 1_000_000  # lowered for testing
                max_flow_size = 2_000_000
                tcp_443_appData_flows = []
                tcp_443_notAppData_flows = []
                tcp_80_flows = []
                tcp_other_flows = []

                # ✅ First: classify all flows
                for ip_port, pkt_list in self.flow_pairs.items():
                        ports = [ip_port[0][1], ip_port[1][1]]
                        # Check if it's a high port UDP flow
                        if all(pkt.haslayer(TCP) for pkt in pkt_list):
                                matched_packets = []
                                unmatched_packets = []
                                if 443 in ports:
                                        for pkt in pkt_list:
                                                if self.sni_match(pkt,self.pattern):
                                                        matched_packets.append(pkt)
                                                else:
                                                        unmatched_packets.append(pkt)
                                        tcp_443_appData_flows.extend(matched_packets)
                                        tcp_443_notAppData_flows.extend(unmatched_packets)
                                elif 80 in ports:
                                        tcp_80_flows.append(pkt_list)
                                else:
                                        tcp_other_flows.append(pkt_list)

                # ✅ Second: now capture flows by category
                if self.capture_file_size(tcp_443_appData_flows, min_flow_size, max_flow_size):
                        return
                if self.total_file_size < min_flow_size:
                        if self.capture_file_size(tcp_443_notAppData_flows, min_flow_size, max_flow_size):
                                return
                if self.total_file_size < min_flow_size:
                        if self.capture_file_size(tcp_80_flows, min_flow_size, max_flow_size):
                                return
                if self.total_file_size < min_flow_size:
                        self.capture_file_size(tcp_other_flows, min_flow_size, max_flow_size)
        # def sni_match(self,packet,pattern):
        #         if packet.haslayer(TLSClientHello):
        #                 sni = packet[TLSClientHello].servername
        #                 if sni and pattern.search(sni):
        #                         print({sni})
        #                         return True
        #                 else:
        #                         return False

        def sni_match(self, packet, pattern):
                if packet.haslayer(TLSClientHello):
                        sni = packet[TLSClientHello].servername
                        print("[DEBUG] TLSClientHello seen, SNI:", sni)
                        return True
                return False

        def capture_file_size(self, list_of_flows, min_size, max_size):
                if self.filtering_complete:
                        return True
                for flow in list_of_flows:
                        flow_size = sum(len(pkt) for pkt in flow)
                        if flow_size > max_size:
                                continue
                        if self.total_file_size + flow_size > max_size:
                                continue
                        self.capture_packets.extend(flow)
                        self.total_file_size += flow_size
                        if (self.total_file_size > min_size) and (self.total_file_size < max_size):
                                wrpcap(self.captured_file_path, self.capture_packets)
                                self.convert_packets_to_flows(self.capture_packets)
                                return True
                if (self.total_file_size > min_size) and (self.total_file_size < max_size):
                        wrpcap(self.captured_file_path, self.capture_packets)
                        self.convert_packets_to_flows(self.capture_packets)
                        return True
                return False
        def convert_packets_to_flows(self, packets):
                packets_to_flow_pairs = defaultdict(list)
                if self.filtering_complete:
                        return
                matched_count = 0
                for pkt in packets:
                        if pkt.haslayer(IP) and pkt.haslayer(TCP):
                                if self.sni_match(pkt,self.pattern):
                                        src_ip = pkt[IP].src
                                        dst_ip = pkt[IP].dst

                                        src_port = pkt[TCP].sport
                                        dst_port = pkt[TCP].dport

                                        ip_port = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
                                        packets_to_flow_pairs[ip_port].append(pkt)
                                        matched_count+=1

                print(matched_count)
                self.filtered_file_size(packets_to_flow_pairs.values())
        def filtered_file_size(self,flows_list):
                min_filtered_size = 100_000
                max_filtered_size = 1_000_000
                filtered_packet = []

                for flow in flows_list:
                        filtered_file_size = sum(len(pkt) for pkt in flow)
                        if (filtered_file_size > min_filtered_size) and (filtered_file_size < max_filtered_size):
                                filtered_packet.extend(flow)
                                wrpcap(self.filtered_file, filtered_packet)
                                self.filtering_complete = True
                                return

input_pcap_file_path = "C:/Users/Gowthami/Desktop/Project/booking.com/ipad 9.pcap"
captured_packets_path = "C:/Users/Gowthami/Desktop/Project/booking.com/ipad 9 C.pcap"
filtered_packets_path = "C:/Users/Gowthami/Desktop/Project/booking.com/ipad 9 F.pcap"

tcpfiltering = Tcpfiltering(input_pcap_file_path, captured_packets_path, filtered_packets_path)
tcpfiltering.process_packets_to_flows()
tcpfiltering.capture_flows()













