import unittest
from datetime import datetime
from io import StringIO
from contextlib import redirect_stdout

from ssh_detector import generate_summary, print_report


class TestReporting(unittest.TestCase):
    def test_generate_summary(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "192.168.1.50", "username": "admin"},
            {"source_ip": "10.0.0.5", "username": "root"},
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "172.16.0.10", "username": "test"},
            {"source_ip": "10.0.0.5", "username": "admin"}
        ]

        alerts = [
            {"source_ip": "192.168.1.50"},
            {"source_ip": "10.0.0.5"},
            {"source_ip": "192.168.1.50"}
        ]

        expected = {
            "total_failed_logins": 6,
            "unique_source_ips": 3,
            "unique_targeted_usernames": 3,
            "total_alerts": 3,
            "suspicious_source_ips": 2
        }

        result = generate_summary(records, alerts)

        self.assertEqual(result, expected)


    def test_empty_summary(self):
        records = []
        alerts = []

        expected = {
            "total_failed_logins": 0,
            "unique_source_ips": 0,
            "unique_targeted_usernames": 0,
            "total_alerts": 0,
            "suspicious_source_ips": 0
        }

        result = generate_summary(records, alerts)

        self.assertEqual(result, expected)


    def test_summary_without_alerts(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "192.168.1.50", "username": "admin"},
            {"source_ip": "192.168.1.50", "username": "root"}
        ]

        alerts = []

        expected = {
            "total_failed_logins": 3,
            "unique_source_ips": 1,
            "unique_targeted_usernames": 2,
            "total_alerts": 0,
            "suspicious_source_ips": 0
        }

        result = generate_summary(records, alerts)

        self.assertEqual(result, expected)


    def test_summary_duplicate_records(self):
        record = {
            "source_ip": "192.168.1.50",
            "username": "root"
        }

        records = [record.copy() for _ in range(5)]
        alerts = []

        expected = {
            "total_failed_logins": 5,
            "unique_source_ips": 1,
            "unique_targeted_usernames": 1,
            "total_alerts": 0,
            "suspicious_source_ips": 0
        }

        result = generate_summary(records, alerts)

        self.assertEqual(result, expected)

    def test_print_report_summary(self):
        summary = {
            "total_failed_logins": 48,
            "unique_source_ips": 6,
            "unique_targeted_usernames": 8,
            "total_alerts": 1,
            "suspicious_source_ips": 1
        }

        alerts = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 4),
                "duration_seconds": 240.0
            }
        ]

        buffer = StringIO()

        with redirect_stdout(buffer):
            print_report(summary, alerts)

        output = buffer.getvalue()

        self.assertIn("SSH Failed Login Report", output)
        self.assertIn("Summary:", output)
        self.assertIn("Total failed logins: 48", output)
        self.assertIn("Unique source IPs: 6", output)
        self.assertIn("Unique targeted usernames: 8", output)
        self.assertIn("Total alerts: 1", output)
        self.assertIn("Suspicious source IPs: 1", output)

    def test_print_report_with_alert(self):
        summary = {
            "total_failed_logins": 5,
            "unique_source_ips": 1,
            "unique_targeted_usernames": 2,
            "total_alerts": 1,
            "suspicious_source_ips": 1
        }

        alerts = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 4),
                "duration_seconds": 240.0
            }
        ]

        buffer = StringIO()

        with redirect_stdout(buffer):
            print_report(summary, alerts)

        output = buffer.getvalue()

        self.assertIn("Detection Alerts:", output)
        self.assertIn("Alert 1", output)
        self.assertIn("Alert type: Potential SSH brute-force", output)
        self.assertIn("Source IP: 192.168.1.50", output)
        self.assertIn("Failed attempts: 5", output)
        self.assertIn("Targeted usernames: admin, root", output)
        self.assertIn("First attempt: 2026-12-10 10:00:00", output)
        self.assertIn("Last attempt: 2026-12-10 10:04:00", output)
        self.assertIn("Duration: 240.0 seconds", output)

    def test_print_report_without_alerts(self):
        summary = {
            "total_failed_logins": 4,
            "unique_source_ips": 1,
            "unique_targeted_usernames": 2,
            "total_alerts": 0,
            "suspicious_source_ips": 0
        }

        alerts = []

        buffer = StringIO()

        with redirect_stdout(buffer):
            print_report(summary, alerts)

        output = buffer.getvalue()

        self.assertIn("Detection Alerts:", output)
        self.assertIn(
            "No potential SSH brute-force activity detected.",
            output
        )

        self.assertNotIn("Alert 1", output)
        self.assertNotIn("Alert type:", output)

    def test_print_report_multiple_alerts(self):
        summary = {
            "total_failed_logins": 10,
            "unique_source_ips": 2,
            "unique_targeted_usernames": 3,
            "total_alerts": 2,
            "suspicious_source_ips": 2
        }

        alerts = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 4),
                "duration_seconds": 240.0
            },
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "10.0.0.5",
                "failed_attempts": 5,
                "targeted_usernames": ["root", "test"],
                "first_attempt": datetime(2026, 12, 10, 11, 0),
                "last_attempt": datetime(2026, 12, 10, 11, 4),
                "duration_seconds": 240.0
            }
        ]

        buffer = StringIO()

        with redirect_stdout(buffer):
            print_report(summary, alerts)

        output = buffer.getvalue()

        self.assertIn("Alert 1", output)
        self.assertIn("Alert 2", output)

        self.assertIn("Source IP: 192.168.1.50", output)
        self.assertIn("Source IP: 10.0.0.5", output)

        self.assertNotIn("Alert 3", output)
