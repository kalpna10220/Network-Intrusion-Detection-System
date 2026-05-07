"""
Main module for the Intrusion Detection System.
Initializes packet sniffing and processes packets.
"""

import logging
import threading
import time

from scapy.all import DNS, IP, TCP, UDP, sniff
from scapy.layers.http import HTTPRequest

from config import INTERFACE
from detection import DetectionEngine
from utils import setup_logging


def packet_callback(packet):
    """Process each captured packet and analyze for suspicious activity."""
    try:
        if IP in packet:
            DetectionEngine.detect_port_scan(packet)
            DetectionEngine.detect_dos(packet)

        if packet.haslayer(HTTPRequest):
            DetectionEngine.detect_suspicious_http(packet)

        # if packet.haslayer(DNS):
        if DNS in packet:
            DetectionEngine.detect_dns_activity(packet)

    except Exception as e:
        logging.error(f"[ERROR] Packet processing error: {e}")


def start_sniffer():
    """Start the packet sniffer in a separate thread."""
    setup_logging()
    logging.info("[*] Starting Network Intrusion Detection System...")

    try:
        # Start sniffing in a separate thread
        sniff_thread = threading.Thread(
            target=lambda: sniff(iface=INTERFACE, prn=packet_callback, store=False)
        )
        sniff_thread.daemon = True
        sniff_thread.start()

        logging.info(f"[*] Sniffing on interface {INTERFACE}")
        return sniff_thread

    except Exception as e:
        logging.error(f"[ERROR] Failed to start packet capture: {e}")
        return None


def main():
    """Main function to run the IDS system without UI."""
    sniff_thread = start_sniffer()

    if sniff_thread:
        try:
            # Keep the main thread alive
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            logging.info("[*] Stopping IDS. Exiting...")
            # Note: The sniff thread will terminate when the main thread exits


if __name__ == "__main__":
    main()
