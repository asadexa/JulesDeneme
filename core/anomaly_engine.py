import logging
import yaml
from core.baseline_manager import BaselineManager
from core.alert_manager import AlertManager

class AnomalyEngine:
    def __init__(self, config_path: str, baseline_manager: BaselineManager, alert_manager: AlertManager):
        self.logger = logging.getLogger("AnomalyEngine")
        self.baseline_manager = baseline_manager
        self.alert_manager = alert_manager

        # Load config
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)

        self.thresholds = self.config.get('thresholds', {})
        self.whitelist = set(self.config.get('whitelist', {}).get('mac_addresses', []))

    def analyze_snmp_data(self, arp_table, mac_table):
        """
        Analyze data polled from SNMP against the baseline.
        """
        # 1. ARP/IP Consistency Check
        for entry in arp_table:
            ip = entry['ip']
            mac = entry['mac']

            # Check for IP Conflict (IP Spoofing) - Same IP, Different MAC
            existing_device = self.baseline_manager.get_device_by_ip(ip)
            if existing_device and existing_device['mac_address'] != mac:
                 self.alert_manager.generate_alert(
                    alert_type="IP_CONFLICT",
                    severity="HIGH",
                    details={
                        "conflicting_ip": ip,
                        "existing_mac": existing_device['mac_address'],
                        "new_mac": mac,
                        "msg": "Two devices claiming same IP (Potential IP Spoofing)"
                    }
                )

            # Check Baseline
            result = self.baseline_manager.update_device(mac, ip=ip)

            if result['is_new']:
                if mac not in self.whitelist:
                    self.alert_manager.generate_alert(
                        alert_type="NEW_DEVICE",
                        severity="LOW",
                        details={"source_mac": mac, "source_ip": ip, "msg": "New device detected on network"}
                    )

            # Check for changes (Spoofing indicators)
            for change in result.get('changes', []):
                if change['field'] == 'ip_address':
                    # IP Changed for same MAC -> Could be DHCP, but could be spoofing if frequent
                    self.alert_manager.generate_alert(
                        alert_type="IP_CHANGE",
                        severity="LOW",
                        details={"source_mac": mac, "old_ip": change['old'], "new_ip": change['new']}
                    )
                if change['field'] == 'vlan':
                    self.alert_manager.generate_alert(
                        alert_type="VLAN_CHANGE",
                        severity="MEDIUM",
                        details={"source_mac": mac, "old_vlan": change['old'], "new_vlan": change['new']}
                    )

        # 2. Rogue Device Detection (Logic: MAC not in baseline/whitelist) is implicitly handled by 'is_new' above.

        # 3. MAC Spoofing (Same MAC, different Port/Interface - requires switch port data)
        # Assuming mac_table has {'mac': '...', 'port_index': '...'}
        for entry in mac_table:
            mac = entry['mac']
            port = entry['port_index']

            # Update device location
            # Note: In a real scenario, we need to map port_index to a human readable interface name
            # using ifName/ifDescr OIDs, but we'll use the index for now.
            result = self.baseline_manager.update_device(mac, interface=str(port))

            for change in result.get('changes', []):
                if change['field'] == 'interface':
                    # MAC moved port.
                    # High severity if it's a critical server or gateway moving ports.
                    self.alert_manager.generate_alert(
                        alert_type="MAC_MOVE",
                        severity="MEDIUM",
                        details={"source_mac": mac, "old_port": change['old'], "new_port": change['new']}
                    )

    def process_packet_event(self, packet_info):
        """
        Callback from PacketSniffer. Analyze real-time packet metadata.
        """
        p_type = packet_info.get('type')

        if p_type == 'ARP':
            src_mac = packet_info['src_mac']
            rate = packet_info['rate']

            # ARP Flood / Poisoning check
            if rate > self.thresholds.get('arp_packet_rate', 10):
                self.alert_manager.generate_alert(
                    alert_type="ARP_FLOOD",
                    severity="HIGH",
                    details={
                        "source_mac": src_mac,
                        "rate": rate,
                        "msg": "High rate of ARP packets detected"
                    }
                )

            # Gratuitous ARP Check (Implementation note: scapy op=2 (is-at) without request)
            # This requires state tracking (did we ask for it?).
            # Simplified: High rate of is-at packets is suspicious.
            if packet_info.get('op') == 2 and rate > 5:
                 self.alert_manager.generate_alert(
                    alert_type="ARP_POISON_SUSPICION",
                    severity="MEDIUM",
                    details={
                        "source_mac": src_mac,
                        "msg": "Frequent ARP replies (potential poisoning)"
                    }
                )

        elif p_type == 'SYN':
            src_ip = packet_info['src_ip']
            rate = packet_info['rate']
            distinct_ports = packet_info['distinct_ports_count']

            # SYN Flood
            if rate > self.thresholds.get('syn_packet_rate', 20):
                 self.alert_manager.generate_alert(
                    alert_type="SYN_FLOOD",
                    severity="HIGH",
                    details={
                        "source_ip": src_ip,
                        "rate": rate
                    }
                )

            # Port Scan
            if distinct_ports > self.thresholds.get('port_scan_distinct_ports', 15):
                self.alert_manager.generate_alert(
                    alert_type="PORT_SCAN",
                    severity="HIGH",
                    details={
                        "source_ip": src_ip,
                        "distinct_ports": distinct_ports
                    }
                )
