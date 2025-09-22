from scapy.all import rdpcap, wrpcap,Raw
from scapy.layers.inet import IP,TCP
from scapy.layers.tls.all import TLSClientHello
import SinglePacketsRemove as Sp
from collections import defaultdict
import re

class Tcpfiltering:
        def __init__(self, input_pcap, captured_path):
                self.input_pcap = input_pcap
                self.captured_file_path = captured_path
                self.flow_pairs = defaultdict(list)
                self.tcp_443_appData_flows = []
                self.tcp_443_nonAppData_flows = []
                self.tcp_80_flows = []
                self.tcp_other_flows = []
                self.total_file_size = 0
                self.capture_packets = []
                self.captured_packets_flow = []

        def toRemoveSinglePackets(self):
                packets = rdpcap(self.input_pcap)
                TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
                tcp_packets = Sp.SinglePacketsRemoval(TCP_packets)
                self.TCP_non_single_packets = tcp_packets.removeSinglePackets()
                wrpcap(self.captured_file_path, self.TCP_non_single_packets)
                for packet in self.TCP_non_single_packets:
                        if packet.haslayer(IP):
                                src_ip = packet[IP].src
                                dst_ip = packet[IP].dst

                                src_port = packet[TCP].sport
                                dst_port = packet[TCP].dport

                                ip_port_pairs = tuple(sorted([(src_ip,src_port),(dst_ip,dst_port)]))
                                self.flow_pairs[ip_port_pairs].append(packet)
        def capture_flows(self):
                app_name = input("Enter app name: ")
                pattern = re.compile(re.escape(app_name), re.IGNORECASE)
                matched = []
                unmatched = []

                for ip_ports,packets_list in self.flow_pairs.items():
                        ports = [ip_ports[0][1],ip_ports[1][1]]
                        if all(pkt.haslayer(TCP) for pkt in packets_list):
                                if 80 in ports:
                                        self.tcp_80_flows.append(packets_list)
                                if not 80 in ports and 443 in ports:
                                        self.tcp_other_flows.append(packets_list)
                                if 443 in ports:
                                        tls_packets = list(filter(lambda pkt: pkt.haslayer(TLSClientHello),packets_list))
                                        for pkt in tls_packets:
                                                try:
                                                        sni = pkt[TLSClientHello].servername
                                                        if isinstance(sni, bytes):
                                                                hostname = sni.decode()
                                                                if pattern.search(hostname):
                                                                        matched.append(pkt)
                                                                else:
                                                                        unmatched.append(pkt)
                                                except Exception:
                                                        continue
                if matched:
                        self.tcp_443_appData_flows.append(matched)
                if unmatched:
                        self.tcp_443_nonAppData_flows.append(unmatched)

        def tcp_443appRelated_flows(self):
                        min_size = 1_000_000
                        max_size = 1_940_000
                        for flow in self.tcp_443_appData_flows:
                                flow_size = len(flow)
                                if flow_size > max_size:
                                        continue
                                if self.total_file_size + flow_size > max_size:
                                        continue
                                self.capture_packets.append(flow)
                                self.total_file_size += flow_size
                                if min_size < self.total_file_size <= max_size:
                                        wrpcap(self.captured_file_path,self.capture_packets)
                                        break
                        if self.total_file_size < min_size:
                                self.tcp_443_notAppRelated_flows()
        def tcp_443_notAppRelated_flows(self):
                min_size = 1_000_000
                max_size = 1_940_000
                for flow in self.tcp_443_nonAppData_flows:
                        flow_size = slen(flow)
                        if flow_size > max_size:
                                continue
                        if self.total_file_size + flow_size > max_size:
                                continue
                        self.capture_packets.append(flow)
                        self.total_file_size += flow_size

                        if min_size < self.total_file_size <= max_size:
                                wrpcap(self.captured_file_path, self.capture_packets)
                                break
                if self.total_file_size < min_size:
                        self.tcp_80_data_flows()
        def tcp_80_data_flows(self):
                min_size = 1_000_000
                max_size = 1_940_000
                for flow in self.tcp_443_nonAppData_flows:
                        flow_size = len(flow)
                        if flow_size > max_size:
                                continue
                        if self.total_file_size + flow_size > max_size:
                                continue
                        self.capture_packets.append(flow)
                        if min_size < self.total_file_size <= max_size:
                                wrpcap(self.captured_file_path, self.capture_packets)
                                break
                if self.total_file_size < min_size:
                        self.tcp_otherData_flows()
        def tcp_otherData_flows(self):
                min_size = 1_000_000
                max_size = 1_940_000
                for flow in self.tcp_other_flows:
                        flow_size = len(flow)
                        if flow_size > max_size:
                                continue
                        if self.total_file_size + flow_size > max_size:
                                continue
                        self.capture_packets.append(flow)
                        if min_size < self.total_file_size <= max_size:
                                wrpcap(self.captured_file_path, self.capture_packets)
                                break

        # def packets_to_flows(self):
        #         packets_flows = defaultdict(list)
        #         for pkt in self.capture_packets:
        #                 if pkt.haslayer(IP):
        #                         src_ip = pkt[IP].srcj
        #                         dst_ip = pkt[IP].dst
        #                 if pkt.haslayer(TCP):
        #                         src_port = pkt[TCP].sport
        #                         dst_port = pkt[TCP].dport
        #                         ip_port = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
        #                         if 443 in (src_port, dst_port):
        #                                 packets_flows[ip_port].append(pkt)
        #
        #         return packets_flows


input_pcap_file_path = "C:\\Users\\Gowthami\\Desktop\\Project\\afreecatv\\iphone SE.pcap"
captured_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\afreecatv\\iphone SE C.pcap"

tcpfiltering = Tcpfiltering(input_pcap_file_path,captured_packets_path)
tcpfiltering.toRemoveSinglePackets()
tcpfiltering.capture_flows()
tcpfiltering.tcp_443appRelated_flows()

# self.captured_packets_flow = self.packets_to_flows()
                                # filtered_packet = []
                                # for flow in self.captured_packets_flow.values():
                                #         filtered_flow_size = sum(len(pkt) for pkt in flow)
                                #         if 100_000 < filtered_flow_size <= min_size:
                                #                 filtered_packet.extend(flow)
                                #                 wrpcap(self.filtered_file, filtered_packet)
                                #                 break












