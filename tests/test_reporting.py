import unittest

from ssh_detector import generate_summary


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