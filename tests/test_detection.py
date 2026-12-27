import unittest

from datetime import datetime

from ssh_detector import group_records_by_ip, detect_brute_force


class TestBruteForceDetection(unittest.TestCase):
    def test_group_records_by_ip(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root"},
            {"source_ip": "10.0.0.5", "username": "test"},
            {"source_ip": "192.168.1.50", "username": "admin"},
            {"source_ip": "192.168.1.50", "username": "root"}
        ]

        result = group_records_by_ip(records)
        expected = {
            "192.168.1.50": [
                {"source_ip": "192.168.1.50", "username": "root"},
                {"source_ip": "192.168.1.50", "username": "admin"},
                {"source_ip": "192.168.1.50", "username": "root"}
            ],
            "10.0.0.5": [
                {"source_ip": "10.0.0.5", "username": "test"}
            ]
        }

        self.assertEqual(result, expected)
        
    def test_group_empty_records(self):
        records = []
        result = group_records_by_ip(records)
        expected = {}
        self.assertEqual(result, expected)

    def test_group_single_record(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root"}
        ]

        result = group_records_by_ip(records)
        expected = {
            "192.168.1.50": [
                {"source_ip": "192.168.1.50", "username": "root"}
            ]
        }

        self.assertEqual(result, expected)

    def test_group_duplicate_records(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root"}
        ] * 3

        result = group_records_by_ip(records)
        expected = {
            "192.168.1.50": [
                {"source_ip": "192.168.1.50", "username": "root"},
                {"source_ip": "192.168.1.50", "username": "root"},
                {"source_ip": "192.168.1.50", "username": "root"}
            ]
        }
        
        self.assertEqual(result, expected)

    def test_detect_brute_force(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 1)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 3)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 4)}
        ]

        result = detect_brute_force(records)
        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root", "test"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 4),
                "duration_seconds": 240.0
            }
        ]

        self.assertEqual(result, expected)

    def test_below_threshold(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 1)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 3)}
        ]

        result = detect_brute_force(records)
        expected = []

        self.assertEqual(result, expected)

    def test_attempts_outside_window(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 4)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 6)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 8)}
        ]

        result = detect_brute_force(records)
        expected = []

        self.assertEqual(result, expected)

    def test_empty_detection_records(self):
        records = []
        result = detect_brute_force(records)
        expected = []

        self.assertEqual(result, expected)

    def test_exact_window_boundary(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 1)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 3)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 5)}
        ]

        result = detect_brute_force(records)
        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root", "test"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 5),
                "duration_seconds": 300.0
            }
        ]

        self.assertEqual(result, expected)

    def test_exceeds_window_boundary(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 1)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 3)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 5, 1)}
        ]

        result = detect_brute_force(records)
        expected = []

        self.assertEqual(result, expected)

    def test_multiple_source_ips(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 1)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 3)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 5)},
            {"source_ip": "10.0.0.5", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 7)},
            {"source_ip": "10.0.0.5", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 8)},
            {"source_ip": "10.0.0.5", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 9)},
            {"source_ip": "10.0.0.5", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 10)},
            {"source_ip": "172.16.0.10", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 12)},
            {"source_ip": "172.16.0.10", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 13)},
            {"source_ip": "172.16.0.10", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 14)},
            {"source_ip": "172.16.0.10", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 15)},
            {"source_ip": "172.16.0.10", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 16)}
        ]

        result = detect_brute_force(records)
        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root", "test"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 5),
                "duration_seconds": 300.0
            },
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "172.16.0.10",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root", "test"],
                "first_attempt": datetime(2026, 12, 10, 10, 12),
                "last_attempt": datetime(2026, 12, 10, 10, 16),
                "duration_seconds": 240.0
            }
        ]

        self.assertEqual(result, expected)

    def test_redundant_alert_suppression(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 0, 30)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 1)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 1, 30)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 2, 30)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 3)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 5)},
        ]

        result = detect_brute_force(records)
        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root", "test"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 2),
                "duration_seconds": 120.0
            }
        ]

        self.assertEqual(result, expected)

    def test_separate_brute_force_bursts(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 1)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 3)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 4)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 20)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 21)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 22)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 23)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 24)}
        ]

        result = detect_brute_force(records)
        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root", "test"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 4),
                "duration_seconds": 240.0
            },
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root", "test"],
                "first_attempt": datetime(2026, 12, 10, 10, 20),
                "last_attempt": datetime(2026, 12, 10, 10, 24),
                "duration_seconds": 240.0
            }
        ]

        self.assertEqual(result, expected)

    def test_unsorted_detection_records(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 3)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 1)},
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 4)},
            {"source_ip": "192.168.1.50", "username": "test", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)},
            {"source_ip": "192.168.1.50", "username": "admin", "parsed_timestamp": datetime(2026, 12, 10, 10, 2)}
        ]

        result = detect_brute_force(records)
        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["admin", "root", "test"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 4),
                "duration_seconds": 240.0
            }
        ]

        self.assertEqual(result, expected)

    def test_invalid_threshold(self):
        invalid_thresholds = [0, -5, "5", 5.5, None, True, False]

        for threshold in invalid_thresholds:
            with self.subTest(threshold=threshold):
                with self.assertRaises(ValueError):
                    detect_brute_force([], threshold=threshold)

    def test_invalid_window_seconds(self):
        invalid_windows = [0, -300, "300", 300.5, None, True, False]

        for window in invalid_windows:
            with self.subTest(window_seconds=window):
                with self.assertRaises(ValueError):
                    detect_brute_force([], window_seconds=window)

    def test_custom_threshold(self):
        records = [
            {
                "source_ip": "192.168.1.50",
                "username": "root",
                "parsed_timestamp": datetime(2026, 12, 10, 10, minute)
            }
            for minute in range(3)
        ]

        result = detect_brute_force(records, threshold=3)
        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 3,
                "targeted_usernames": ["root"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 2),
                "duration_seconds": 120.0
            }
        ]

        self.assertEqual(result, expected)

    def test_custom_window_seconds(self):
        records = [
            {
                "source_ip": "192.168.1.50",
                "username": "root",
                "parsed_timestamp": datetime(2026, 12, 10, 10, minute)
            }
            for minute in range(0, 9, 2)
        ]

        result = detect_brute_force(records, window_seconds=600)

        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 5,
                "targeted_usernames": ["root"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 8),
                "duration_seconds": 480.0
            }
        ]

        self.assertEqual(result, expected)

    def test_threshold_of_one(self):
        records = [
            {"source_ip": "192.168.1.50", "username": "root", "parsed_timestamp": datetime(2026, 12, 10, 10, 0)}
        ]

        result = detect_brute_force(records, threshold=1)

        expected = [
            {
                "alert_type": "Potential SSH brute-force",
                "source_ip": "192.168.1.50",
                "failed_attempts": 1,
                "targeted_usernames": ["root"],
                "first_attempt": datetime(2026, 12, 10, 10, 0),
                "last_attempt": datetime(2026, 12, 10, 10, 0),
                "duration_seconds": 0.0
            }
        ]

        self.assertEqual(result, expected)