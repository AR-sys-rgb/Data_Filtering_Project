from scapy.all import rdpcap, wrpcap
from scapy.layers.inet import IP,TCP
from scapy.packet import Raw
import SinglePacketsRemove as Sp
from collections import defaultdict
import re
import os
from itertools import combinations
from pathlib import Path

class Tcp80filtering:
    def __init__(self, input_pcap, captured_pcap,output_pcap, app_name, url, max_flows = 3):
        self.input_pcap = input_pcap
        self.captured_file_path = captured_pcap
        self.captured_pcap1 = captured_pcap
        self.output_pcap = output_pcap
        self.flow_pairs = defaultdict(list)
        self.flow_pairs1 = defaultdict(list)
        self.max_flows = max_flows
        self.total_file_size = 0
        self.capture_packets = []
        self.filtering_complete = False
        self.appName = app_name.lower()
        self.url = url.lower()
        self.tcp_80_appData_flows = []
        self.tcp_80_appData_flow_keys = set()
        self.domain_pattern = re.compile(re.escape(self.url),re.IGNORECASE)
    def process_packets_to_flows(self):
        packets = rdpcap(self.input_pcap)
        TCP_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
        TCP_non_single_packets = Sp.SinglePacketsRemoval(TCP_packets).removeSinglePackets()

        for packet in TCP_non_single_packets:
            src,dst = packet[IP].src, packet[IP].dst
            sport,dport = packet[TCP].sport, packet[TCP].dport
            ip_port_pairs = tuple(sorted([(src, sport), (dst, dport)]))
            self.flow_pairs[ip_port_pairs].append(packet)

    def match_http_url(self, pkt):
        if not pkt.haslayer(Raw):
            return False
        try:
            payload = pkt[Raw].load.decode(errors="ignore").lower()

            # Host, Referer, Request path
            host_match = re.search(r"host:\s*([^\r\n]+)", payload)
            referer_match = re.search(r"referer:\s*([^\r\n]+)", payload)
            request_match = re.search(r"(get|post|head|put|delete|options)\s+(\S+)", payload)

            # Extract values safely
            host_val = host_match.group(1).strip() if host_match else ""
            referer_val = referer_match.group(1).strip() if referer_match else ""
            path_val = request_match.group(2).strip() if request_match else ""

            # Check if our domain appears in Host or Referer (most reliable)
            if self.domain_pattern.search(host_val) or self.domain_pattern.search(referer_val):
                return True

            # Fallback: match full payload for the URL (sometimes embedded in cookies, referrer chains)
            if self.domain_pattern.search(payload):
                return True

            return False
        except Exception as e:
            print(f"[WARN] HTTP URL match failed: {e}")
            return False

    def capture_flows(self):
        min_flow_size = 1_000_000
        max_flow_size = 2_000_000
        tcp_80_notAppData_flows = []
        tcp_443_flows = []
        tcp_other_flows = []

        for ip_port, pkt_list in self.flow_pairs.items():
            ports = [ip_port[0][1], ip_port[1][1]]

            # Only check first 5 packets of the flow for app identification
            if any(self.match_http_url(pkt) for pkt in pkt_list[:5]):

                self.tcp_80_appData_flows.append(pkt_list)
                self.tcp_80_appData_flow_keys.add(ip_port)
            elif 80 in ports:
                tcp_80_notAppData_flows.append(pkt_list)
            elif 443 in ports:
                tcp_443_flows.append(pkt_list)
            else:
                tcp_other_flows.append(pkt_list)
        for flow_list in [self.tcp_80_appData_flows, tcp_80_notAppData_flows, tcp_443_flows, tcp_other_flows]:
            if self.capture_file_size(flow_list, min_flow_size, max_flow_size):
                break

    def capture_file_size(self, list_of_flows, min_size, max_size):
        max_single_flow_size = 1_000_000

        if self.filtering_complete:
            return True
        for flow in list_of_flows:
            flow_size = sum(len(pkt) for pkt in flow)
            if flow_size > max_single_flow_size:
                continue
            if self.total_file_size + flow_size > max_size:
                continue
            self.capture_packets.extend(flow)
            self.total_file_size += flow_size
            if (self.total_file_size >= min_size):
                self.write_captured_file()
                return True
        if (self.total_file_size >= min_size):
            self.write_captured_file()
            return True
        return False
    def write_captured_file(self):
        try:
            wrpcap(str(self.captured_file_path), self.capture_packets)
            final_size = os.path.getsize(str(self.captured_file_path)) / 1_000_000
            print(f"Stage 1 captured PCap: {self.captured_file_path}{final_size:.2f} MB")
            self.filtering_complete = True
        except Exception as e:
            print(f"Failed to write PCAP: {e}")

    def convert_packets_to_flows(self):
        packets = rdpcap(str(self.captured_file_path))
        tcp_packets = [pkt for pkt in packets if pkt.haslayer(IP) and pkt.haslayer(TCP)]
        for pkt in tcp_packets:
            src, dst = pkt[IP].src, pkt[IP].dst
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            flow_key = tuple(sorted([(src, sport), (dst, dport)]))
            self.flow_pairs1[flow_key].append(pkt)
        print(f" Total TCP flows detected: {len(self.flow_pairs1)}")

    def extract_flows(self):
        min_total = 100_000  # 100 KB
        max_total = 1_000_000  # 1000 KB
        app_flows = []

        print("\n🔍 Scanning captured flows for app data on TCP port 80 (Host match)...")

        # Step 1 — Filter only port 80 flows that match app domain via Host header
        for key, flow in self.flow_pairs1.items():
            ports = [key[0][1], key[1][1]]
            if 80 not in ports:
                continue

            # Check if flow belongs to the target app domain
            if any(self.match_http_url(pkt) for pkt in flow[:10]):  # only check first few packets
                size = sum(len(p) for p in flow)
                app_flows.append((key, size, flow))

        if not app_flows:
            print("❌ No app-related HTTP flows (port 80) found based on Host header.")
            return

        # Log size statistics
        sizes = [s for _, s, _ in app_flows]
        print(f"✅ Found {len(app_flows)} app-data HTTP flows "
              f"(min={min(sizes) / 1000:.1f} KB, max={max(sizes) / 1000:.1f} KB)")

        # Step 2 — Choose only one flow: the largest within the range
        valid_flows = [(k, s, f) for (k, s, f) in app_flows if min_total <= s <= max_total]

        if not valid_flows:
            # fallback: largest under max_total
            valid_flows = [(k, s, f) for (k, s, f) in app_flows if s < max_total]

        if not valid_flows:
            print("❌ No app-data flow found under 1000 KB.")
            return

        # Select the single best flow
        key, size, flow = max(valid_flows, key=lambda x: x[1])
        print(f"✅ Selected one app-data flow {key} ({size / 1000:.1f} KB)")

        # Step 3 — Write this single flow to output PCAP
        wrpcap(str(self.output_pcap), flow)
        print(f"\n🎯 Final filtered PCAP written: {self.output_pcap} "
              f"({size / 1_000_000:.2f} MB, 1 flow)")


input_pcap = "C:/Users/Gowthami/Desktop/Achana_October/iOS/firefox3/ipad 9.pcap"
captured_pcap = "C:/Users/Gowthami/Desktop/Achana_October/iOS/firefox3/ipad 9 C.pcap"
output_filtered_pcap = "C:/Users/Gowthami/Desktop/Achana_October/iOS/firefox3/ipad 9 F.pcap"

app_name = input("Enter the app name: ").strip()
if not app_name:
    raise ValueError("App name cannot be empty.")

url = input("Enter the URL related to the app: ").strip()
if not url:
    raise ValueError("URL cannot be empty.")

print(f"App Name: {app_name}")
print(f"URL: {url}")

tcpfiltering = Tcp80filtering(input_pcap, captured_pcap, output_filtered_pcap, app_name,url)
tcpfiltering.process_packets_to_flows()
tcpfiltering.capture_flows()
tcpfiltering.convert_packets_to_flows()
tcpfiltering.extract_flows()























