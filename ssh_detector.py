import re
import ipaddress
from datetime import datetime


def parse_ssh_failed_login(log_line):

    match = re.search(
        r"^(\w+\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        r"\s+\w+\s+sshd\[\d+\]:\s+"
        r"Failed password for (?:invalid user )?"
        r"(\w+) from (\S+) port (\d+)\s+ssh2$", 
        log_line
    )
    
    if not match:
        return None
    
    timestamp = match.group(1)
    username = match.group(2)
    source_ip = match.group(3)
    source_port = match.group(4)

    try:
        ipaddress.ip_address(source_ip)
    except ValueError:
        return None
    
    source_port = int(source_port)

    if source_port < 1 or source_port > 65535: 
        return None
    
    return {
        "timestamp": timestamp,
        "username": username,
        "source_ip": source_ip,
        "source_port": source_port
    }


def process_log_files(input_file_path):
    records = []
    
    with open(input_file_path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.rstrip("\r\n")
            result = parse_ssh_failed_login(line)

            if result is not None:
                records.append(result)

    return records


def count_failed_logins(records):
    counts = {}

    for record in records:
        ip = record["source_ip"]
        counts[ip] = counts.get(ip, 0) + 1

    return counts


def get_targeted_usernames(records):
    targeted_user = {}

    for record in records:
        ip = record["source_ip"]
        username = record["username"]

        if ip in targeted_user:
            targeted_user[ip].add(username)
        else:
            targeted_user[ip] = {username}

    return targeted_user


def parse_syslog_timestamp(timestamp, year):
    parts = timestamp.split() 

    if len(parts) != 3:
        raise ValueError("Invalid syslog timestamp format")

    month = parts[0]
    day = parts[1]
    time = parts[2]
    full_timestamp = f"{month} {day} {year} {time}"
    return datetime.strptime(full_timestamp, "%b %d %Y %H:%M:%S")


def assign_years_to_records(records, start_year):
    month_numbers = {
        "Jan": 1,
        "Feb": 2,
        "Mar": 3,
        "Apr": 4,
        "May": 5,
        "Jun": 6,
        "Jul": 7,
        "Aug": 8,
        "Sep": 9,
        "Oct": 10,
        "Nov": 11,
        "Dec": 12
    }

    current_year = start_year
    previous_month = None
    processed_records = []

    for record in records:
        timestamp = record["timestamp"]
        parts = timestamp.split()

        if len(parts) != 3:
            raise ValueError("Invalid syslog timestamp format")
        
        month = parts[0]

        if month not in month_numbers:
            raise ValueError("Invalid month")
        
        current_month = month_numbers[month]

        if previous_month == 12 and current_month == 1:
            current_year += 1

        parsed_datetime = parse_syslog_timestamp(timestamp, current_year)

        updated_record = record.copy()
        updated_record["parsed_timestamp"] = parsed_datetime

        processed_records.append(updated_record)

        previous_month = current_month

    return processed_records


def sort_records_by_timestamp(records):
    sorted_records = sorted(records, key=lambda record: record["parsed_timestamp"])

    return sorted_records


def calculate_time_difference(first_record, second_record):
    first_timestamp = first_record["parsed_timestamp"]
    second_timestamp = second_record["parsed_timestamp"]

    time_difference = second_timestamp - first_timestamp

    return time_difference.total_seconds()


def group_records_by_ip(records):
    records_by_ip = {}

    for record in records:
        ip = record["source_ip"]

        if ip in records_by_ip:
            records_by_ip[ip].append(record)
        else:
            records_by_ip[ip] = [record]

    return records_by_ip


def detect_brute_force(records, threshold=5, window_seconds=300):
    if type(threshold) is not int or threshold <= 0:
        raise ValueError("Invalid threshold")

    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("Invalid window seconds")

    alerts = []
    records_by_ip = group_records_by_ip(records)

    for ip, ip_records in records_by_ip.items():
        sorted_records = sort_records_by_timestamp(ip_records)
        left = 0
        alert_triggered = False

        for right in range(len(sorted_records)):
            window_duration = calculate_time_difference(sorted_records[left], sorted_records[right])

            while window_duration > window_seconds:
                left += 1
                window_duration = calculate_time_difference(sorted_records[left], sorted_records[right])

            window_count = right - left + 1

            if window_count >= threshold and not alert_triggered:
                window_records = sorted_records[left:right + 1]

                targeted_usernames = sorted(
                    get_targeted_usernames(window_records)[ip]
                )

                alert = {
                    "alert_type": "Potential SSH brute-force",
                    "source_ip": ip,
                    "failed_attempts": window_count,
                    "targeted_usernames": targeted_usernames,
                    "first_attempt": window_records[0]["parsed_timestamp"],
                    "last_attempt": window_records[-1]["parsed_timestamp"],
                    "duration_seconds": window_duration
                }

                alerts.append(alert)
                alert_triggered = True

            if window_count < threshold:
                alert_triggered = False

    return alerts


def generate_summary(records, alerts):

    summary = {
        "total_failed_logins": len(records),
        "unique_source_ips": len({record["source_ip"] for record in records}),
        "unique_targeted_usernames": len({record["username"] for record in records}),
        "total_alerts": len(alerts),
        "suspicious_source_ips": len({alert["source_ip"] for alert in alerts})
    }

    return summary


def print_report(summary, alerts):
    print("=" * 40)
    print("SSH Failed Login Report")
    print("=" * 40)

    print("\nSummary:")
    print(f"Total failed logins: {summary['total_failed_logins']}")
    print(f"Unique source IPs: {summary['unique_source_ips']}")
    print(f"Unique targeted usernames: {summary['unique_targeted_usernames']}")
    print(f"Total alerts: {summary['total_alerts']}")
    print(f"Suspicious source IPs: {summary['suspicious_source_ips']}")

    print("\nDetection Alerts:")

    if not alerts:
        print("No potential SSH brute-force activity detected.")
    
    for index, alert in enumerate(alerts, start=1):
        print("-" * 40)
        print(f"Alert {index}")
        print(f"Alert type: {alert['alert_type']}")
        print(f"Source IP: {alert['source_ip']}")
        print(f"Failed attempts: {alert['failed_attempts']}")
        print(f"Targeted usernames: {', '.join(alert['targeted_usernames'])}")
        print(f"First attempt: {alert['first_attempt']}")
        print(f"Last attempt: {alert['last_attempt']}")
        print(f"Duration: {alert['duration_seconds']} seconds")

    if alerts:
        print("-" * 40)
    