# Detect suspicious pattern:
# failed login → then success
from collections import defaultdict

def detect_success_after_fail(logs):
    alerts = []
    failed_ips = set()

    for log in logs:
        if log["event"] == "login_failed" and log["ip"]:
            failed_ips.add(log["ip"])

        elif log["event"] == "login_success" and log["ip"]:
            if log["ip"] in failed_ips:
                alerts.append({
                    "type": "SUSPICIOUS_LOGIN",
                    "ip": log["ip"],
                    "severity": "MEDIUM",
                    "message": "Successful login after failed attempts"
                })
                failed_ips.discard(log["ip"])

    return alerts