import re
import ipaddress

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
    counts ={}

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