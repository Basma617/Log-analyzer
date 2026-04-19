# Detect scanning behavior (one IP hitting many ports)

from collections import defaultdict

def detect_port_scan(logs, threshold=3):

    # dictionary: {ip: set_of_ports}
    # set = stores UNIQUE ports only
    ip_ports = defaultdict(set)

    alerts = []

    for log in logs:

        # Check if it's a connection event with IP and port
        if log["event"] == "connection" and log["ip"] and log["port"]:

            # Add port to the set (duplicates automatically ignored)
            ip_ports[log["ip"]].add(log["port"])

    # Check each IP
    for ip, ports in ip_ports.items():

        # If IP accessed many different ports → suspicious
        if len(ports) >= threshold:

            alerts.append({
                "type": "PORT_SCAN",
                "ip": ip,
                "severity": "MEDIUM",
                "message": f"Accessed {len(ports)} different ports"
            })

    return alerts