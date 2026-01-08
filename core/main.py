import time
import logging
import threading
import schedule
import signal
import sys
import yaml
import os

# Ensure core is in path if running from root
sys.path.append(os.getcwd())

from core.snmp_collector import SNMPCollector
from core.packet_sniffer import PacketSniffer
from core.baseline_manager import BaselineManager
from core.anomaly_engine import AnomalyEngine
from core.alert_manager import AlertManager

# Setup Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("logs/system.log"),
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger("Main")

class NetworkGuardian:
    def __init__(self, config_path="core/config.yaml"):
        self.config_path = config_path
        self._load_config()

        # Initialize Components
        self.db_manager = BaselineManager(self.config['general']['db_path'])
        self.alert_manager = AlertManager(self.config['general']['log_file'], self.db_manager)
        self.anomaly_engine = AnomalyEngine(self.config_path, self.db_manager, self.alert_manager)

        self.sniffer = None
        if self.config['features']['enable_packet_sniffing']:
            self.sniffer = PacketSniffer(
                self.config['general']['interface'],
                self.anomaly_engine.process_packet_event
            )

        self.snmp_collectors = []
        if self.config['features']['enable_snmp_discovery']:
            for target in self.config['snmp']['targets']:
                self.snmp_collectors.append(
                    SNMPCollector(target, self.config['snmp']['community'])
                )

        self.running = True

    def _load_config(self):
        try:
            with open(self.config_path, 'r') as f:
                self.config = yaml.safe_load(f)
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
            sys.exit(1)

    def snmp_job(self):
        """Scheduled job to poll SNMP devices."""
        logger.info("Starting SNMP Polling cycle...")
        for collector in self.snmp_collectors:
            try:
                arp_data = collector.get_arp_table()
                mac_data = collector.get_mac_address_table()

                # Feed to anomaly engine
                self.anomaly_engine.analyze_snmp_data(arp_data, mac_data)

            except Exception as e:
                logger.error(f"Error during SNMP poll for {collector.target_ip}: {e}")

        # Create a snapshot after polling
        if self.config['features']['enable_active_baseline']:
            self.db_manager.create_snapshot()

        logger.info("SNMP Polling cycle complete.")

    def start(self):
        # Start Sniffer
        if self.sniffer:
            self.sniffer.start()

        # Schedule SNMP
        poll_interval = self.config['snmp']['poll_interval']
        schedule.every(poll_interval).seconds.do(self.snmp_job)

        # Run SNMP once immediately
        if self.config['features']['enable_snmp_discovery']:
            threading.Thread(target=self.snmp_job).start()

        logger.info("System Started. Press Ctrl+C to stop.")

        try:
            while self.running:
                schedule.run_pending()
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        logger.info("Stopping system...")
        self.running = False
        if self.sniffer:
            self.sniffer.stop()
        sys.exit(0)

if __name__ == "__main__":
    guardian = NetworkGuardian()
    guardian.start()
