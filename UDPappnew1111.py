import os
import sys
import json
import csv
import shutil
import datetime
from pathlib import Path
from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP, UDP, TCP
from collections import defaultdict
import SinglePacketsRemove as Sp

class UDPfiltering:
    def __init__(self, input_pcap, captured_path, filtered_path):
        self.input_pcap = input_pcap
        self.captured_file = captured_path
        self.filtered_file = filtered_path
        self.flow_pairs = defaultdict(list)
        self.total_file_size = 0
        self.capture_packets = []
        self.filtering_complete = False

    def process_packets_to_flows(self):
        packets = rdpcap(self.input_pcap)
        ip_packets = [pkt for pkt in packets if IP in pkt]
        udp_tcp_packets = [pkt for pkt in ip_packets if TCP in pkt or UDP in pkt]
        udp_non_single_packets = Sp.SinglePacketsRemoval(udp_tcp_packets).removeSinglePackets()
        for packet in udp_non_single_packets:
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
            ip_port_pairs = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
            self.flow_pairs[ip_port_pairs].append(packet)

    def capture_flows(self):
        min_flow_size = 1_000_000  # lowered for testing
        max_flow_size = 2_000_000

        udp_high_port_flows = []
        udp_443_80_flows = []
        tcp_flows = []

        # ✅ First: classify all flows
        for ip_port, pkt_list in self.flow_pairs.items():
            ports = [ip_port[0][1],ip_port[1][1]]
                    # Check if it's a high port UDP flow
            if all(pkt.haslayer(UDP) for pkt in pkt_list):
                if 80 in ports or 443 in ports:
                    udp_443_80_flows.append(pkt_list)
                else:
                    udp_high_port_flows.append(pkt_list)
            elif all(pkt.haslayer(TCP)for pkt in pkt_list):
                tcp_flows.append(pkt_list)

        # ✅ Second: now capture flows by category
        if self.capture_file_size(udp_high_port_flows, min_flow_size, max_flow_size):
            return
        if self.total_file_size < min_flow_size:
            if self.capture_file_size(udp_443_80_flows, min_flow_size, max_flow_size):
                return
        if self.total_file_size < min_flow_size:
            self.capture_file_size(tcp_flows, min_flow_size, max_flow_size)
    def capture_file_size(self, list_of_flows,min_size,max_size):
        max_single_flow_size = 1_000_000

        if self.filtering_complete:
            return True
        for flow in list_of_flows:
            flow_size = sum(len(pkt) for pkt in flow)
            if flow_size > max_single_flow_size:
                continue
            if flow_size > max_size:
                continue
            if self.total_file_size + flow_size > max_size:
                continue
            self.capture_packets.extend(flow)
            self.total_file_size+=flow_size
            if (self.total_file_size > min_size) and (self.total_file_size < max_size):
                wrpcap(self.captured_file, self.capture_packets)
                self.convert_packets_to_flows(self.capture_packets)
                return True
        if (self.total_file_size > min_size) and (self.total_file_size < max_size):
            wrpcap(self.captured_file, self.capture_packets)
            self.convert_packets_to_flows(self.capture_packets)
            return True
        return False
    def convert_packets_to_flows(self,packets):
        packets_to_flow_pairs = defaultdict(list)
        if self.filtering_complete:
            return
        for pkt in packets:
            if pkt.haslayer(IP) and pkt.haslayer(UDP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst

                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
                if 443 in [src_port,dst_port] or 80 in [src_port,dst_port]:
                    continue
                ip_port_pairs = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
                packets_to_flow_pairs[ip_port_pairs].append(pkt)
        sorted_pairs = dict(sorted(packets_to_flow_pairs.items(),key=lambda item:max(item[0][0][1],item[0][1][1]),reverse=True))
        self.filtered_file_size(sorted_pairs.values())
    def filtered_file_size(self,flows_list):
        min_filtered_size = 100_000
        max_filtered_size = 1_000_000
        filtered_packet = []

        for flow in flows_list:
            filtered_file_size = sum(len(pkt) for pkt in flow)
            if (filtered_file_size > min_filtered_size) and (filtered_file_size < max_filtered_size):
                filtered_packet.append(flow)
                wrpcap(self.filtered_file,filtered_packet)
                self.filtering_complete = True
                return

        print("⚠ No enough flows found for filtered file.")
def log_processing(row_data, log_file):
    header = ["timestamp", "app_name", "platform", "input_pcap", "captured_pcap",
              "filtered_pcap", "archive_path", "status"]
    file_exists = log_file.exists()
    with open(log_file, "a", newline="") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(header)
        writer.writerow(row_data)

if __name__ == "__main__":
    base_dir = Path(r"/home/spirent/Documents/HTTPS/data/HTTPS/")
    archive_dir = base_dir / "Archive"
    logs_dir = base_dir / "logs"
    logs_dir.mkdir(exist_ok=True)
    today_str = datetime.datetime.now().strftime("%Y-%m-%d")
    log_file = logs_dir / f"processing_log_{today_str}.csv"
    sni_map_path = Path(r"/home/spirent/Documents/HTTPS/Scripts/udp_map.json")

    with open(udp_map_path, "r") as f:
        udp_map = json.load(f)

    for pcap_file in base_dir.rglob("*.pcap"):
        if "_filtered" in pcap_file.name or "_captured" in pcap_file.name or "Archive" in str(pcap_file):
            continue

        app_name = pcap_file.parents[1].name if len(pcap_file.parents) > 1 else "unknown"
        platform = pcap_file.parent.name

        output_folder = pcap_file.parent / today_str
        output_folder.mkdir(parents=True, exist_ok=True)
        captured_pcap = output_folder / f"{pcap_file.stem}_captured.pcap"
        filtered_pcap = output_folder / f"{pcap_file.stem}_filtered.pcap"

        print(f"\nProcessing {app_name.upper()} ({platform.upper()})  {pcap_file.name}")
        try:

            udpfiltering = UDPfiltering(pcap_file, captured_pcap, filtered_pcap)
            udpfiltering.process_packets_to_flows()
            udpfiltering.capture_flows()
            archive_path = archive_dir / today_str / app_name / platform
            archive_path.mkdir(parents=True, exist_ok=True)
            shutil.move(str(pcap_file), archive_path / pcap_file.name)
            status = "Success"
            print(f"Archived  {archive_path / pcap_file.name}")

        except Exception as e:
            status = f"Failed - {e}"
            print(f"Error processing {pcap_file.name}: {e}")
        finally:
            log_row = [datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), app_name, platform,
                       str(pcap_file), str(captured_pcap), str(filtered_pcap),
                       str(archive_path if 'archive_path' in locals() else ''), status]
            log_processing(log_row, log_file)

    print(f"\nSucessfully completed filtering of {today_str} and Logs saved.")




