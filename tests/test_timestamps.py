import unittest
from datetime import datetime

from ssh_detector import parse_syslog_timestamp, assign_years_to_records, sort_records_by_timestamp, calculate_time_difference


class TestTimestampProcessing(unittest.TestCase):
    def test_valid_timestamp(self):
        timestamp = "Dec 10 10:02:15"
        year = 2026
        
        output = parse_syslog_timestamp(timestamp, year)
        expected = datetime(2026, 12, 10, 10, 2, 15)

        self.assertEqual(output, expected)

    def test_single_digit_day(self):
        timestamp = "Dec  9 10:02:15"
        year = 2026
        
        output = parse_syslog_timestamp(timestamp, year)
        expected = datetime(2026, 12, 9, 10, 2, 15)

        self.assertEqual(output, expected)

    def test_invalid_timestamp(self):
        invalid_timestamps = [
        "Feb 30 10:02:15",
        "Dec 10 25:02:15",
        "Dec 10 10:70:15",
        "Invalid timestamp",
        "Dec 10",
        ""
        ]

        for timestamp in invalid_timestamps:
            with self.subTest(timestamp=timestamp):
                with self.assertRaises(ValueError):
                    parse_syslog_timestamp(timestamp, 2026)

    def test_assign_years_same_year(self):
        records = [
            {"timestamp": "Mar 10 10:00:00", "source_ip": "192.168.1.10"},
            {"timestamp": "Mar 11 11:00:00", "source_ip": "192.168.1.10"}
        ]

        result = assign_years_to_records(records, 2026)

        expected_first = datetime(2026, 3, 10, 10, 0, 0)
        expected_second = datetime(2026, 3, 11, 11, 0, 0)

        self.assertEqual(result[0]["parsed_timestamp"], expected_first)
        self.assertEqual(result[1]["parsed_timestamp"], expected_second)

    def test_assign_years_rollover(self):
        records = [
            {"timestamp": "Dec 31 23:59:50"},
            {"timestamp": "Jan  1 00:00:10"}
        ]

        result = assign_years_to_records(records, 2026)

        expected_first = datetime(2026, 12, 31, 23, 59, 50)
        expected_second = datetime(2027, 1, 1, 0, 0, 10)

        self.assertEqual(result[0]["parsed_timestamp"], expected_first)
        self.assertEqual(result[1]["parsed_timestamp"], expected_second)

    def test_assign_years_multiple_rollovers(self):
        records = [
            {"timestamp": "Dec 31 23:59:50"},
            {"timestamp": "Jan  1 00:00:10"},
            {"timestamp": "Dec 31 23:59:50"},
            {"timestamp": "Jan  1 00:00:10"}
        ]

        result = assign_years_to_records(records, 2026)
        
        expected_first = datetime(2026, 12, 31, 23, 59, 50)
        expected_second = datetime(2027, 1, 1, 0, 0, 10)
        expected_third = datetime(2027, 12, 31, 23, 59, 50)
        expected_fourth = datetime(2028, 1, 1, 0, 0, 10)

        self.assertEqual(result[0]["parsed_timestamp"], expected_first)
        self.assertEqual(result[1]["parsed_timestamp"], expected_second)
        self.assertEqual(result[2]["parsed_timestamp"], expected_third)
        self.assertEqual(result[3]["parsed_timestamp"], expected_fourth)
        

    def test_assign_years_empty_records(self):
        records = []

        result = assign_years_to_records(records, 2026)

        expected = []

        self.assertEqual(result, expected)

    def test_assign_years_preserves_original(self):
        records = [
            {"timestamp": "Dec 31 23:59:50", "source_ip": "192.168.1.50"}
        ]

        result = assign_years_to_records(records, 2026)

        self.assertNotIn("parsed_timestamp", records[0])
        self.assertIn("parsed_timestamp", result[0])
        self.assertIsNot(records[0], result[0])

    def test_assign_years_leap_year(self):
        records = [
            {"timestamp": "Dec 31 23:59:50"},
            {"timestamp": "Jan  1 00:00:10"},
            {"timestamp": "Feb 29 12:00:00"}
        ]

        result = assign_years_to_records(records, 2023)

        expected = datetime(2024, 2, 29, 12, 0, 0)

        self.assertEqual(result[2]["parsed_timestamp"], expected)

    def test_sort_records_by_timestamp(self):
        records = [
            {"source_ip": "192.168.1.50", "parsed_timestamp": datetime(2026, 12, 10, 10, 5, 0)},
            {"source_ip": "192.168.1.50", "parsed_timestamp": datetime(2026, 12, 10, 10, 1, 0)},
            {"source_ip": "192.168.1.50", "parsed_timestamp": datetime(2026, 12, 10, 10, 3, 0)}
        ]

        result = sort_records_by_timestamp(records)

        expected = [
            records[1],
            records[2],
            records[0]
        ]

        self.assertEqual(result, expected)

    def test_sort_records_empty(self):
        records = []

        result = sort_records_by_timestamp(records)

        expected = []
        
        self.assertEqual(result, expected)

    def test_sort_preserves_original_record(self):
        records = [
            {"source_ip": "192.168.1.50", "parsed_timestamp": datetime(2026, 12, 10, 10, 5, 0)},
            {"source_ip": "192.168.1.50", "parsed_timestamp": datetime(2026, 12, 10, 10, 1, 0)},
            {"source_ip": "192.168.1.50", "parsed_timestamp": datetime(2026, 12, 10, 10, 3, 0)}
        ]

        original_records = records.copy()

        result = sort_records_by_timestamp(records)

        self.assertEqual(records, original_records)
        self.assertEqual(result, [records[1], records[2], records[0]])


    def test_time_difference_seconds(self):
        first_record = {
            "source_ip": "192.168.1.50",
            "parsed_timestamp": datetime(2026, 12, 10, 10, 2, 15)
        }

        second_record = {
            "source_ip": "192.168.1.50",
            "parsed_timestamp": datetime(2026, 12, 10, 10, 3, 45)
        }

        result = calculate_time_difference(first_record, second_record)

        expected = 90.0

        self.assertEqual(result, expected)

    def test_time_difference_across_midnight(self):
        first_record = {
            "source_ip": "192.168.1.50",
            "parsed_timestamp": datetime(2026, 12, 31, 23, 59, 50)
        }

        second_record = {
            "source_ip": "192.168.1.50",
            "parsed_timestamp": datetime(2027, 1, 1, 0, 0, 10)
        }

        result = calculate_time_difference(first_record, second_record)
        
        expected = 20.0

        self.assertEqual(result, expected)

    def test_time_difference_same_timestamp(self):
        first_record = {
            "source_ip": "192.168.1.50",
            "parsed_timestamp": datetime(2026, 12, 10, 10, 2, 15)
        }

        second_record = {
            "source_ip": "192.168.1.50",
            "parsed_timestamp": datetime(2026, 12, 10, 10, 2, 15)
        }

        result = calculate_time_difference(first_record, second_record)

        expected = 0.0

        self.assertEqual(result, expected)

    def test_time_difference_reverse_order(self):
        first_record = {
            "source_ip": "192.168.1.50",
            "parsed_timestamp": datetime(2026, 12, 10, 10, 3, 45)
        }

        second_record = {
            "source_ip": "192.168.1.50",
            "parsed_timestamp": datetime(2026, 12, 10, 10, 2, 15)
        }

        result = calculate_time_difference(first_record, second_record)

        expected = -90.0

        self.assertEqual(result, expected)

    def test_assign_years_invalid_timestamp(self):
        invalid_timestamps = [
            "",
            "Dec 10",
            "Abc 10 10:02:15",
            "Feb 30 10:02:15",
            "Dec 10 25:02:15"
        ]

        for timestamp in invalid_timestamps:
            with self.subTest(timestamp=timestamp):
                records = [
                    {"timestamp": timestamp}
                ]

                with self.assertRaises(ValueError):
                    assign_years_to_records(records, 2026)
