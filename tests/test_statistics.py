import unittest

from ssh_detector import count_failed_logins, get_targeted_usernames


class TestFailedLoginStatistics(unittest.TestCase):

    def test_count_failed_logins(self):
        records = [
            {
                "username": "root",
                "source_ip": "192.168.1.50",
            },
            {
                "username": "admin",
                "source_ip": "192.168.1.50",
            },
            {
                "username": "root",
                "source_ip": "10.0.0.5",
            }
        ]

        counts = count_failed_logins(records)

        expected = {
            "192.168.1.50": 2,
            "10.0.0.5": 1
        }

        self.assertEqual(counts, expected)

    def test_empty_records(self):
        records = []

        counts = count_failed_logins(records)

        expected = {}

        self.assertEqual(counts, expected)

    def test_unique_ips(self):
        records = [
            {
                "source_ip": "192.168.1.10"
            },
            {
                "source_ip": "192.168.1.20"
            },
            {
                "source_ip": "10.0.0.5"
            }
        ]

        counts = count_failed_logins(records)
        
        expected = {
            "192.168.1.10": 1,
            "192.168.1.20": 1,
            "10.0.0.5": 1
        }

        self.assertEqual(counts, expected)

    def test_repeated_ip(self):
        records = [{"source_ip": "192.168.1.50"}] * 5

        counts = count_failed_logins(records)
            
        expected = {"192.168.1.50": 5}

        self.assertEqual(counts, expected)

    def test_targeted_usernames(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "192.168.1.50", "username": "admin"},
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "10.0.0.5", "username": "test"}
        ]

        usernames = get_targeted_usernames(records)

        expected = {
            "192.168.1.50": {"root", "admin"},
            "10.0.0.5": {"test"}
        }

        self.assertEqual(usernames, expected)

    def test_repeated_username(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "192.168.1.50", "username": "root"}
        ]

        usernames = get_targeted_usernames(records)

        expected = {"192.168.1.50": {"root"}}

        self.assertEqual(usernames, expected)

    def test_unique_usernames(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "192.168.1.50", "username": "admin"},
            {"source_ip": "192.168.1.50", "username": "test"}
        ]

        usernames = get_targeted_usernames(records)

        expected = {"192.168.1.50": {"root", "admin", "test"}}

        self.assertEqual(usernames, expected)

    def test_empty_targeted_usernames(self):
        records = []

        usernames = get_targeted_usernames(records)
        
        expected = {}

        self.assertEqual(usernames, expected)