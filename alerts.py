# Stores alerts in memory

class AlertManager:

    def __init__(self):
        self.alerts = []  # list to store all alerts

    def store(self, new_alerts):
        # add new alerts to existing list
        self.alerts.extend(new_alerts)

    def get_all(self):
        # return all stored alerts
        return self.alerts