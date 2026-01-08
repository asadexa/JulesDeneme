import json
import logging
import datetime
import os
import sys

class AlertManager:
    def __init__(self, log_file: str = "logs/alerts.log", db_manager=None):
        self.logger = logging.getLogger("AlertManager")
        self.log_file = log_file
        self.db_manager = db_manager

        # Ensure log directory exists
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)

        # File handler for alerts specifically
        self.file_handler = logging.FileHandler(self.log_file)
        self.file_handler.setFormatter(logging.Formatter('%(message)s'))
        self.file_logger = logging.getLogger("AlertsOnly")
        self.file_logger.addHandler(self.file_handler)
        self.file_logger.setLevel(logging.INFO)

    def generate_alert(self, alert_type: str, severity: str, details: dict):
        """
        Generate, log, and store an alert.
        """
        alert = {
            "timestamp": datetime.datetime.now().isoformat(),
            "alert_type": alert_type,
            "severity": severity,
            "confidence": details.get("confidence", 1.0),
            **details
        }

        # Log to JSON file
        try:
            json_log = json.dumps(alert)
            self.file_logger.info(json_log)

            # Also log to main application log for visibility
            self.logger.warning(f"ALERT [{severity}]: {alert_type} - {details.get('source_mac', 'Unknown Source')}")

            # Store in DB if available
            if self.db_manager:
                self.db_manager.log_alert(alert)

        except Exception as e:
            self.logger.error(f"Failed to process alert: {e}")

if __name__ == "__main__":
    am = AlertManager()
    am.generate_alert("TEST_ALERT", "LOW", {"source_mac": "00:00:00:00:00:00", "msg": "Test"})
