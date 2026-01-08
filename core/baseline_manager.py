import sqlite3
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Tuple

class BaselineManager:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.logger = logging.getLogger("BaselineManager")
        self._init_db()

    def _init_db(self):
        """Initialize the SQLite database schema."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Table: Devices (The current known state of the network)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS devices (
                mac_address TEXT PRIMARY KEY,
                ip_address TEXT,
                interface TEXT,
                vlan TEXT,
                vendor TEXT,
                first_seen DATETIME,
                last_seen DATETIME,
                is_trusted INTEGER DEFAULT 0
            )
        ''')

        # Table: Snapshots (Historical records for baseline comparison)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                device_count INTEGER,
                data_json TEXT
            )
        ''')

        # Table: Alerts (Persistent storage for alerts)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                alert_type TEXT,
                severity TEXT,
                source_mac TEXT,
                details TEXT
            )
        ''')

        conn.commit()
        conn.close()

    def update_device(self, mac: str, ip: str = None, interface: str = None, vlan: str = None) -> Dict:
        """
        Update a device's record or create a new one.
        Returns a dict containing 'is_new' (bool) and 'changes' (list of changed fields).
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('SELECT * FROM devices WHERE mac_address = ?', (mac,))
        row = cursor.fetchone()

        now = datetime.now()
        result = {'is_new': False, 'changes': []}

        if row is None:
            # New Device
            self.logger.info(f"New device detected: {mac} ({ip})")
            cursor.execute('''
                INSERT INTO devices (mac_address, ip_address, interface, vlan, first_seen, last_seen, is_trusted)
                VALUES (?, ?, ?, ?, ?, ?, 0)
            ''', (mac, ip, interface, vlan, now, now))
            result['is_new'] = True
        else:
            # Existing Device - Check for changes
            # schema: mac(0), ip(1), int(2), vlan(3), vendor(4), first(5), last(6), trusted(7)
            current_ip = row[1]
            current_interface = row[2]
            current_vlan = row[3]

            if ip and current_ip != ip:
                result['changes'].append({'field': 'ip_address', 'old': current_ip, 'new': ip})
                # Update IP
                cursor.execute('UPDATE devices SET ip_address = ? WHERE mac_address = ?', (ip, mac))

            if interface and current_interface != interface:
                result['changes'].append({'field': 'interface', 'old': current_interface, 'new': interface})
                cursor.execute('UPDATE devices SET interface = ? WHERE mac_address = ?', (interface, mac))

            if vlan and current_vlan != vlan:
                result['changes'].append({'field': 'vlan', 'old': current_vlan, 'new': vlan})
                cursor.execute('UPDATE devices SET vlan = ? WHERE mac_address = ?', (vlan, mac))

            # Update last_seen
            cursor.execute('UPDATE devices SET last_seen = ? WHERE mac_address = ?', (now, mac))

        conn.commit()
        conn.close()
        return result

    def get_device(self, mac: str) -> Optional[Dict]:
        """Retrieve device details by MAC."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM devices WHERE mac_address = ?', (mac,))
        row = cursor.fetchone()
        conn.close()

        if row:
            return dict(row)
        return None

    def get_device_by_ip(self, ip: str) -> Optional[Dict]:
        """Retrieve device details by IP."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM devices WHERE ip_address = ?', (ip,))
        row = cursor.fetchone()
        conn.close()

        if row:
            return dict(row)
        return None

    def create_snapshot(self):
        """Take a snapshot of the current device table."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('SELECT * FROM devices')
        devices = [dict(row) for row in cursor.fetchall()]

        now = datetime.now()
        data_json = json.dumps(devices, default=str)

        cursor.execute('''
            INSERT INTO snapshots (timestamp, device_count, data_json)
            VALUES (?, ?, ?)
        ''', (now, len(devices), data_json))

        conn.commit()
        conn.close()
        self.logger.info(f"Baseline snapshot created with {len(devices)} devices.")

    def log_alert(self, alert_data: Dict):
        """Log an alert to the database."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO alerts (timestamp, alert_type, severity, source_mac, details)
            VALUES (?, ?, ?, ?, ?)
        ''', (
            alert_data.get('timestamp'),
            alert_data.get('alert_type'),
            alert_data.get('severity'),
            alert_data.get('source_mac'),
            json.dumps(alert_data)
        ))

        conn.commit()
        conn.close()
