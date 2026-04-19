# Detect external IPs (simple rule-based)

def detect_ip_reputation(logs):

    alerts = []

    for log in logs:

        ip = log["ip"]

        # If IP exists and is NOT local network
        if ip and not ip.startswith("192.168"):

            alerts.append({
                "type": "EXTERNAL_IP_ACTIVITY",
                "ip": ip,
                "severity": "LOW",
                "message": "External IP detected"
            })

    return alerts