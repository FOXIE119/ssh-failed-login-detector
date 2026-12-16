import unittest
import tempfile
from pathlib import Path

from ssh_detector import process_log_files

class TestLogProcessing(unittest.TestCase):

    def test_process_log_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = Path(temp_dir) / "auth.log"

            log_path.write_text(
                "Dec 10 10:02:31 ubuntu sshd[1025]: Failed password for invalid user admin from 192.168.1.50 port 50215 ssh2\n"
                "Dec 10 10:03:02 ubuntu sshd[1026]: Accepted password for analyst from 192.168.1.20 port 50216 ssh2\n"
                "Dec 10 10:02:31 ubuntu sshd[1025]: Failed password for invalid user admin from 10.0.0.5 port 50215 ssh2\n",
                encoding="utf-8"
            )
                
            records = process_log_files(log_path)

            self.assertEqual(len(records), 2)

            source_ips = [record["source_ip"] for record in records]

            self.assertIn("192.168.1.50", source_ips)
            self.assertIn("10.0.0.5", source_ips)
            self.assertNotIn("192.168.1.20", source_ips)

    def test_empty_log_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = Path(temp_dir) / "auth.log"

            log_path.write_text("", encoding="utf-8")

            records = process_log_files(log_path)
            
            self.assertEqual(records, [])

    def test_no_failed_logins(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = Path(temp_dir) / "auth.log"

            log_path.write_text(
                "Dec 10 10:03:02 ubuntu sshd[1026]: Accepted password for analyst from 192.168.1.20 port 50216 ssh2\n"
                "Dec 10 10:04:35 ubuntu sshd[1030]: Accepted publickey for analyst from 192.168.1.20 port 50219 ssh2\n",
                encoding="utf-8"
            )

            records = process_log_files(log_path)

            self.assertEqual(records, [])

    def test_missing_log_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            nonexistent_path = Path(temp_dir) / "missing.log"

            with self.assertRaises(FileNotFoundError):
                process_log_files(nonexistent_path)
        

