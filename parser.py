# Convert raw log text into structured data
# so detectors can analyze it easily
import re

def parse_logs(raw_logs):
    logs = []

    for line in raw_logs.split("\n"):
        line = line.strip()

        if not line:
            continue

        ip = None
        port = None

        # IP
        match_ip = re.search(r"\d+\.\d+\.\d+\.\d+", line)
        if match_ip:
            ip = match_ip.group()

        # Port
        match_port = re.search(r"port (\d+)", line)
        if match_port:
            port = match_port.group(1)

        # Event
        event = "unknown"
        if "FAILED" in line:
            event = "login_failed"
        elif "SUCCESS" in line:
            event = "login_success"
        elif "port" in line:
            event = "connection"

        logs.append({
            "raw": line,
            "ip": ip,
            "port": port,
            "event": event
        })

    return logs