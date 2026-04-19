
#defaultdict is like a normal dictionary but smarter — it never crashes when a key doesn't exist yet.
# Detect repeated failed logins from the same IP

from collections import defaultdict  # import special dictionary that auto-initializes values

def detect_bruteforce(logs, threshold=3):
    """
    logs: list of parsed logs
    threshold: number of failed attempts before alert
    """

    # dictionary: {ip: number_of_failed_attempts}
    # defaultdict(int) → default value is 0
    failed_count = defaultdict(int)

    alerts = []  # list to store detected alerts

    # Loop through each log entry
    for log in logs:

        # Check if this log is a failed login AND has an IP
        if log["event"] == "login_failed" and log["ip"]:

            # Increase counter for this IP
            failed_count[log["ip"]] += 1

    # Now check which IPs exceeded the threshold
    for ip, count in failed_count.items():

        if count >= threshold:

            # Create alert dictionary
            alerts.append({
                "type": "BRUTE_FORCE",
                "ip": ip,
                "severity": "HIGH",
                "message": f"{count} failed logins detected"
            })

    return alerts  # return all detected alerts