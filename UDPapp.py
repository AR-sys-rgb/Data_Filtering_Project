import argparse
from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP, UDP
from collections import defaultdict
import SinglePacketsRemove as Sp

class UDPfiltering:
    def __init__(self, input_pcap, captured_path, filtered_path):
        self.input_pcap = input_pcap
        self.captured_file = captured_path
        self.filtered_file = filtered_path

    def udp_packets(self):
        """
            Loads only UDP packets excluding TCP AND QUIC protocols.
            Removes single packets
            """
        packets = rdpcap(self.input_pcap)
        udp_packets = [pkt for pkt in packets if pkt.haslayer("IP") and pkt.haslayer("UDP") and pkt[UDP].sport != 443 and pkt[UDP].dport != 443]

        #creating object for class SinglePacketsRemoval
        udp_packets = Sp.SinglePacketsRemoval(udp_packets)

        #method to remove single packets
        self.udp_non_single_packets = udp_packets.removeSinglePackets()

    def udpCapturing(self):
        self.flow_pairs = defaultdict(list)
        """
            Loads UDP packets based on ip pairs
                    """
        for pkt in self.udp_non_single_packets:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

            #sort according to similar ip port pairs
            ip_pairs = tuple(sorted([(src_ip, src_port),(dst_ip, dst_port)]))

            #append the udp packets into a default dictionary
            self.flow_pairs[ip_pairs].append(pkt)

        total_file_size = 0
        max_size = 2_000_000
        self.captured_packets = []
        """ 
            Iterate the dictionary values and calculate the length 
            of each flow and check if the flow length is lesser than 
            1_000_000, if yes then add the flow to new captured list
                    """
        for ip_adrress, packets_list in self.flow_pairs.items():
            #calculates the length of each flow
            packet_length = [len(pkt) for pkt in packets_list]

            #add the elements of the flow
            flow_size = sum(packet_length)

            #if flow size greater than 2Mb dont add to list
            if flow_size > max_size:
                continue
            if total_file_size+flow_size > max_size:
                continue
            #if flow size lesser than 2Mb add to list
            self.captured_packets.extend(packets_list)
            total_file_size += flow_size

        #write the captured packets list in specified file path
        wrpcap(self.captured_file,self.captured_packets)

    def udpFiltering(self):
        """
            Iterates the captured packets list, appends flows to dictionary,
            calculates the length of each flow, then verifies if the flow size
            is between 100Kb to 1000KB, if yes add the flows to new list
                            """
        captured_packets_flow_pairs = defaultdict(list)
        for pkt in self.captured_packets:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
            ip_pairs = tuple(sorted([(src_ip,src_port),(dst_ip,dst_port)]))

            #append the flows to default dictionary
            captured_packets_flow_pairs[ip_pairs].append(pkt)

        self.filtered_packet = []

        #iterates the dictionary, calculates the flow size in each iteration
        for ip_adrress, packets_list in captured_packets_flow_pairs.items():
            packet_length = [len(pkt) for pkt in packets_list]

            #calculates the sum of elements in each flow
            flow_size = sum(packet_length)

            #checks if the flow size is between 100KB and 1000KB
            if 100_000 < flow_size < 1_000_000:
                self.filtered_packet.extend(packets_list)
                break
            # if not self.filtered_packet:
            #     print("No valid flows found for filtering. Exiting without writing file.")
            #     return

        #write the filtered packets list in specified file path
        wrpcap(self.filtered_file,self.filtered_packet)

input_pcap_file_path = "C:\\Users\\Gowthami\\Desktop\\Project\\imo\\Moto g64.pcap"
captured_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\imo\\Moto g64 C.pcap"
filtered_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\imo\\Moto g64 F.pcap"

udpfiltering = UDPfiltering(input_pcap_file_path, captured_packets_path, filtered_packets_path)
udpfiltering.udp_packets()
udpfiltering.udpCapturing()
udpfiltering.udpFiltering()



