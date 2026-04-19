# Flask entry point (The backend = the brain of the application) server)
# This file runs the web server (Flask)
#A server is just a program that:
#👉 waits for requests
#👉 sends a response back
#Flask is just a tool that turns your Python code into a web server
#So instead of running: python script.py
#You get: http://localhost:5000
# It connects all modules: parser + detectors + alerts
# and sends data to the dashboard
from flask import Flask, render_template, request, jsonify
from parser import parse_logs
from alerts import AlertManager

from detectors.brute_force import detect_bruteforce
from detectors.ip_reputation import detect_ip_reputation
from detectors.port_scan import detect_port_scan
from detectors.success_after_fail import detect_success_after_fail

app = Flask(__name__)

alert_manager = AlertManager()


@app.route("/")
def home():
    return render_template("dashboard.html")


@app.route("/analyser", methods=["POST"])
def analyser():

    # get logs from frontend
    logs = request.json.get("logs")

    # parse logs
    parsed_logs = parse_logs(logs)

    # run detectors
    alerts = []
    alerts += detect_bruteforce(parsed_logs)
    alerts += detect_ip_reputation(parsed_logs)
    alerts += detect_port_scan(parsed_logs)
    alerts += detect_success_after_fail(parsed_logs)

    # store alerts
    alert_manager.store(alerts)

    return jsonify(alerts)


@app.route("/alerts")
def get_alert():
    return jsonify(alert_manager.get_all())


if __name__ == "__main__":
    app.run(debug=True)