import logging
import threading
from scapy.all import sniff, ARP, TCP, IP, Ether
from collections import defaultdict, deque
import time

class PacketSniffer:
    def __init__(self, interface: str, anomaly_engine_callback=None):
        self.interface = interface
        self.logger = logging.getLogger("PacketSniffer")
        self.running = False
        self.callback = anomaly_engine_callback

        # Statistics buffers (sliding window-ish)
        self.arp_stats = defaultdict(list)  # src_mac -> [timestamps]
        self.syn_stats = defaultdict(list)  # src_ip -> [timestamps]
        self.distinct_ports = defaultdict(set) # src_ip -> {dst_ports}

    def start(self):
        """Start sniffing in a background thread."""
        self.running = True
        self.thread = threading.Thread(target=self._sniff_loop)
        self.thread.daemon = True
        self.thread.start()
        self.logger.info(f"Packet sniffing started on {self.interface}")

    def stop(self):
        self.running = False

    def _sniff_loop(self):
        # Filter: ARP or TCP SYN
        filter_str = "arp or (tcp[tcpflags] & tcp-syn != 0)"
        try:
            sniff(iface=self.interface,
                  filter=filter_str,
                  prn=self._process_packet,
                  store=0,
                  stop_filter=lambda x: not self.running)
        except Exception as e:
            self.logger.error(f"Sniffing error: {e}")

    def _process_packet(self, packet):
        try:
            timestamp = time.time()

            # ARP Analysis
            if ARP in packet:
                src_mac = packet[ARP].hwsrc
                src_ip = packet[ARP].psrc
                op = packet[ARP].op # 1=who-has, 2=is-at

                # Update stats
                self.arp_stats[src_mac].append(timestamp)
                self._cleanup_stats(self.arp_stats[src_mac])

                packet_info = {
                    'type': 'ARP',
                    'src_mac': src_mac,
                    'src_ip': src_ip,
                    'op': op,
                    'timestamp': timestamp,
                    'rate': len(self.arp_stats[src_mac]) # Requests in last N seconds
                }

                if self.callback:
                    self.callback(packet_info)

            # TCP SYN Analysis (Port Scanning)
            elif TCP in packet and IP in packet:
                src_ip = packet[IP].src
                dst_port = packet[TCP].dport
                flags = packet[TCP].flags

                if flags & 0x02: # SYN set
                    self.syn_stats[src_ip].append(timestamp)
                    self._cleanup_stats(self.syn_stats[src_ip])

                    self.distinct_ports[src_ip].add(dst_port)
                    # Periodically clear distinct ports?
                    # For now, just keep growing until callback handles it or we optimize.
                    # Optimization: Reset distinct ports if idle for a while, or handle in anomaly engine.

                    packet_info = {
                        'type': 'SYN',
                        'src_ip': src_ip,
                        'dst_port': dst_port,
                        'timestamp': timestamp,
                        'rate': len(self.syn_stats[src_ip]),
                        'distinct_ports_count': len(self.distinct_ports[src_ip])
                    }

                    if self.callback:
                        self.callback(packet_info)

        except Exception as e:
            self.logger.debug(f"Packet processing error: {e}")

    def _cleanup_stats(self, timestamp_list, window=10):
        """Keep only timestamps within the last 'window' seconds."""
        now = time.time()
        while timestamp_list and now - timestamp_list[0] > window:
            timestamp_list.pop(0)

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sniffer = PacketSniffer("eth0", lambda x: print(x))
    # sniffer.start()
    # time.sleep(10)
    # sniffer.stop()
