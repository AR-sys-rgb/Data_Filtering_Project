import argparse
from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP, UDP, TCP
from collections import defaultdict
import SinglePacketsRemove as Sp

class UDPfiltering:
    def __init__(self, input_pcap, captured_path, filtered_path):
        self.input_pcap = input_pcap
        self.captured_file = captured_path
        self.filtered_file = filtered_path
        self.min_size = 1_000_000
        self.max_size = 2_000_000
        self.total_file_size = 0
        self.flow_pairs = defaultdict(list)
        self.udp_443_80_flows = []
        self.udp_high_port_flows = []
        self.tcp_flows = []
        self.capture_packets = []
        self.filtered_packet = []

    def udp_packets(self):
        """
            Loads only UDP packets excluding TCP AND QUIC protocols.
            Removes single packets
            """
        packets = rdpcap(self.input_pcap)
        ip_packets = [pkt for pkt in packets if IP in pkt]
        udp_tcp_packets = [pkt for pkt in ip_packets if TCP in pkt or UDP in pkt]
        udp_packets = Sp.SinglePacketsRemoval(udp_tcp_packets)

        #method to remove single packets
        self.non_single_packets = udp_packets.removeSinglePackets()
        wrpcap(self.captured_file, self.non_single_packets)

        for packet in self.non_single_packets:
            if packet.haslayer(IP):
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
            if packet.haslayer(UDP):
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            elif packet.haslayer(TCP):
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            else:
                continue
            ip_port_pairs = tuple(sorted([(src_ip, src_port),(dst_ip, dst_port)]))
            #append the udp packets into a default dictionary
            self.flow_pairs[ip_port_pairs].append(packet)
    def captureFlows(self):
        for ip_ports,packets_list in self.flow_pairs.items():
            ports = [ip_ports[0][1],ip_ports[1][1]]
            if all(pkt.haslayer(UDP) for pkt in packets_list):
                if 443 in ports or 80 in ports:
                    self.udp_443_80_flows.append(packets_list)
                else:
                    self.udp_high_port_flows.append(packets_list)
            elif all(pkt.haslayer(TCP) for pkt in packets_list):
                self.tcp_flows.append(packets_list)
    def capture_udp_flows(self):
       min_size = 1_000_000
       max_size = 2_000_000
       for flow in self.udp_high_port_flows:
           flow_size = sum(len(pkt) for pkt in flow)
           if flow_size > max_size:
                continue
           if self.total_file_size + flow_size > max_size:
               continue
           self.capture_packets.extend(flow)
           self.total_file_size += flow_size
           if min_size < self.total_file_size <= max_size:
               wrpcap(self.captured_file, self.capture_packets)
               self.udp_filtering()
               break
       if self.total_file_size < min_size:
           self.capture_80_443_flows()
    def capture_80_443_flows(self):
        min_size = 1_000_000
        max_size = 2_000_000
        for flow in self.udp_443_80_flows:
            flow_size = sum(len(pkt) for pkt in flow)
            if flow_size > max_size:
                continue
            if self.total_file_size + flow_size > max_size:
                continue
            self.capture_packets.extend(flow)
            self.total_file_size += flow_size
            if min_size < self.total_file_size <= max_size:
                wrpcap(self.captured_file, self.capture_packets)
                self.udp_filtering()
                break
        if self.total_file_size < min_size:
            self.capture_tcp_flows()

    def capture_tcp_flows(self):
        min_size = 1_000_000
        max_size = 2_000_000
        for flow in self.tcp_flows:
            flow_size = sum(len(pkt) for pkt in flow)
            if flow_size > max_size:
                continue
            if self.total_file_size + flow_size > max_size:
                continue
            self.capture_packets.extend(flow)
            self.total_file_size += flow_size
            if min_size < self.total_file_size <= max_size:
                wrpcap(self.captured_file, self.capture_packets)
                self.udp_filtering()
                break
    def udp_filtering(self):
        for flow in self.capture_packets:
            filtered_flow_size = sum(len(pkt) for pkt in flow)
            if 100_000 < filtered_flow_size <= self.min_size:
                self.filtered_packet.append(flow)
                wrpcap(self.filtered_file, self.filtered_packet)
                break

input_pcap_file_path = "C:\\Users\\Gowthami\\Desktop\\Project\\Among_Us1\\ipad mini.pcap"
captured_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\Among_Us1\\ipad mini C.pcap"
filtered_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\Among_Us1\\Moto g64 F.pcap"

udpfiltering = UDPfiltering(input_pcap_file_path, captured_packets_path, filtered_packets_path)
quit = udpfiltering.udp_packets()
udpfiltering.captureFlows()
udpfiltering.capture_udp_flows()

