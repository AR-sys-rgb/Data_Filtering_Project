from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP,TCP
from scapy.layers.tls.handshake import TLSClientHello
import SinglePacketsRemove as Sp

class Tcpfiltering:
        def __init__(self, input_pcap, captured_path):
                self.input_pcap = input_pcap
                self.captured_file = captured_path

        def tcp_packets(self):
                packets = rdpcap(self.input_pcap)
                TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
                tcp_packets = Sp.SinglePacketsRemoval(TCP_packets)
                self.TCP_non_single_packets = tcp_packets.removeSinglePackets()
                wrpcap(self.captured_file, self.TCP_non_single_packets)

input_pcap_file_path = "C:\\Users\\Gowthami\\Desktop\\Project\\afreecatv\\iphone 7.pcap"
captured_packets_path = "C:\\Users\\Gowthami\\Desktop\\Project\\afreecatv\\iphone 72.pcap"

tcpfiltering = Tcpfiltering(input_pcap_file_path,captured_packets_path)
tcpfiltering.tcp_packets()
















