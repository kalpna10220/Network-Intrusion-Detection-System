"""
Improved detection logic for different types of network attacks and suspicious activities.
"""

import logging
import time
from collections import defaultdict

from scapy.all import DNS, IP, TCP, UDP
from scapy.layers.http import HTTPRequest

from config import THRESHOLD_DOS, TIME_WINDOW
from utils import send_alert

# Initialize tracking variables
port_scan_tracker = defaultdict(lambda: {"ports": set(), "last_alert": 0})
ip_packet_counter = defaultdict(int)
last_reset_time = time.time()
dos_alert_times = defaultdict(float)
visited_websites = []

port_scan_tracker = defaultdict(lambda: {"ports": set(), "first_seen": time.time()})
PORT_SCAN_THRESHOLD = 150
PORT_SCAN_WINDOW = 10  # seconds


class DetectionEngine:
    @staticmethod
    def detect_port_scan(packet):
        """Detect potential port scanning activity based on SYN packets to many ports."""
        if IP in packet and TCP in packet:
            src_ip = packet[IP].src
            dst_port = packet[TCP].dport

            # Only track SYN packets
            if not packet[TCP].flags & 0x02:
                return

            current_time = time.time()
            record = port_scan_tracker[src_ip]

            # Reset if time window exceeded
            if current_time - record["first_seen"] > PORT_SCAN_WINDOW:
                record["ports"].clear()
                record["first_seen"] = current_time

            record["ports"].add(dst_port)

            if len(record["ports"]) > PORT_SCAN_THRESHOLD:
                from utils import logging

                logging.warning(
                    f"[PORT SCAN DETECTED] Source: {src_ip}, Ports: {sorted(record['ports'])}"
                )
                send_alert(
                    "Port Scan Detected",
                    f"Source: {src_ip}, Ports: {sorted(record['ports'])}",
                )
                record["ports"].clear()

    @staticmethod
    def detect_dos(packet):
        global last_reset_time
        current_time = time.time()

        if current_time - last_reset_time > TIME_WINDOW:
            ip_packet_counter.clear()
            last_reset_time = current_time

        if IP in packet and TCP in packet:
            src_ip = packet[IP].src

            # Count only TCP SYN packets
            if packet[TCP].flags & 0x02:
                ip_packet_counter[src_ip] += 1
                from utils import logging

                logging.info(
                    f"[DoS MONITOR] SYN from {src_ip}, count: {ip_packet_counter[src_ip]}"
                )

                if ip_packet_counter[src_ip] > THRESHOLD_DOS:
                    logging.warning(f"[DoS ATTACK DETECTED] Source: {src_ip}")
                    send_alert(
                        "DoS Attack Detected", f"Excessive SYN packets from {src_ip}"
                    )
                    ip_packet_counter[src_ip] = 0

    @staticmethod
    def detect_suspicious_http(packet):
        if packet.haslayer(HTTPRequest):
            http_layer = packet[HTTPRequest]
            host = (
                http_layer.Host.decode(errors="ignore")
                if http_layer.Host
                else "Unknown"
            )
            path = http_layer.Path.decode(errors="ignore") if http_layer.Path else "/"
            url = f"http://{host}{path}"

            from utils import logging

            logging.info(f"[HTTP TRAFFIC] Request to {url}")

            if "suspicious" in url.lower():
                logging.warning(f"[SUSPICIOUS HTTP DETECTED] URL: {url}")
                send_alert("Suspicious HTTP Detected", f"URL: {url}")

    @staticmethod
    def detect_dns_activity(packet):
        if packet.haslayer(DNS) and packet[DNS].qd:
            try:
                domain = packet[DNS].qd.qname.decode(errors="ignore")
            except:
                domain = "<invalid domain>"

            from utils import logging

            logging.info(f"[DNS QUERY] Domain: {domain}")

            if "malicious" in domain.lower():
                logging.warning(f"[MALICIOUS DNS DETECTED] Domain: {domain}")
                send_alert("Malicious DNS Query", f"Domain: {domain}")
