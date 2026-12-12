import unittest

from ssh_detector import parse_ssh_failed_login

class TestSSHParser(unittest.TestCase):

    def test_valid_failed_login(self):
        log_line = (
            "Dec 10 10:02:15 ubuntu sshd[1024]: "
            "Failed password for root from 192.168.1.50 port 50214 ssh2"
        )

        expected = {
            "timestamp": "Dec 10 10:02:15",
            "username": "root",
            "source_ip": "192.168.1.50",
            "source_port": 50214
        }

        result = parse_ssh_failed_login(log_line)

        self.assertEqual(result, expected)

    def test_invalid_username(self):
        log_line = (
            "Dec 10 10:02:31 ubuntu sshd[1025]: "
            "Failed password for invalid user admin "
            "from 192.168.1.50 port 50215 ssh2"
        )

        result = parse_ssh_failed_login(log_line)

        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "admin")

    def test_successful_login(self):
        log_line = (
            "Dec 10 10:03:02 ubuntu sshd[1026]: "
            "Accepted password for analyst from 192.168.1.20 port 50216 ssh2"
        )

        result = parse_ssh_failed_login(log_line)

        self.assertIsNone(result)

    def test_invalid_port(self):
        test_cases = [
            (0, False),
            (1, True),
            (50214, True),
            (65536, False),
            (70000, False)
        ]

        for port, should_accept in test_cases:
            with self.subTest(port=port):
                # Build the log using this port
                log_line = (
                    f"Dec 10 10:02:15 ubuntu sshd[1024]: "
                    f"Failed password for root from 192.168.1.50 port {port} ssh2"
                )
        
                # Call the parser
                result = parse_ssh_failed_login(log_line)
                
                # Check the expected result
                if should_accept:
                    self.assertIsNotNone(result)
                    self.assertEqual(result["source_port"], port)
                else:
                    self.assertIsNone(result)

    def test_missing_information(self):
        log_line = (
            "Dec 10 10:02:15 ubuntu sshd[1024]: "
            "Failed password for root from port 50214 ssh2"
        )

        result = parse_ssh_failed_login(log_line)

        self.assertIsNone(result)

    def test_single_digit_day(self):
        log_line = (
            "Dec  9 10:02:15 ubuntu sshd[1024]: "
            "Failed password for root from 192.168.1.50 port 50214 ssh2"
        )

        result = parse_ssh_failed_login(log_line)

        self.assertIsNotNone(result)
        self.assertEqual(result['timestamp'], "Dec  9 10:02:15")

    def test_invalid_source_ip(self):
        test_cases = [
            ("192.168.1.50", True),
            ("2001:db8::1", True),
            ("999.999.999.999", False),
            ("hello-world", False)
        ]

        for ip, should_accept in test_cases:
            with self.subTest(ip=ip):
                # Build the log using this ip
                log_line = (
                    f"Dec 10 10:02:15 ubuntu sshd[1024]: "
                    f"Failed password for root from {ip} port 50214 ssh2"
                )
        
                # Call the parser
                result = parse_ssh_failed_login(log_line)
                
                # Check the expected result
                if should_accept:
                    self.assertIsNotNone(result)
                    self.assertEqual(result["source_ip"], ip)
                else:
                    self.assertIsNone(result)

    def test_malformed_log(self):
        malformed_logs = [
            (
                "Extra text before Failed password",
                "Dec 10 10:02:15 ubuntu sshd[1024]: Random message Failed password for root from 192.168.1.50 port 50214 ssh2"
            ),
            (
                "Completely unrelated log message",
                "Dec 10 10:02:15 ubuntu systemd[1]: Started Daily Cleanup Service"
            ),
            (
                "Missing sshd[PID]: prefix",
                "Dec 10 10:02:15 ubuntu Failed password for root from 192.168.1.50 port 50214 ssh2"
            ),
        ]

        for description, log in malformed_logs:
            with self.subTest(description=description):
                self.assertIsNone(parse_ssh_failed_login(log))

    def test_invalid_ending(self):
        test_cases = [
            (
                "Valid ending",
                "Dec 10 10:02:15 ubuntu sshd[1024]: Failed password for root from 192.168.1.50 port 50214 ssh2",
                True
            ),
            (
                "Letters after port number",
                "Dec 10 10:02:15 ubuntu sshd[1024]: Failed password for root from 192.168.1.50 port 50214abc ssh2",
                False
            ),
            (
                "Missing ssh2",
                "Dec 10 10:02:15 ubuntu sshd[1024]: Failed password for root from 192.168.1.50 port 50214",
                False
            ),
            (
                "Extra text after ssh2",
                "Dec 10 10:02:15 ubuntu sshd[1024]: Failed password for root from 192.168.1.50 port 50214 ssh2 extra",
                False
            ),
        ]

        for description, log, should_match in test_cases:
            with self.subTest(description=description):
                result = parse_ssh_failed_login(log)

                if should_match:
                    self.assertIsNotNone(result)
                else:
                    self.assertIsNone(result)
