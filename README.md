# Log Analyser 

## Overview
Log Analyser is a web-based cybersecurity project that simulates a SOC (Security Operations Center) dashboard. It processes security logs, analyzes events, and identifies potential threats using rule-based detection techniques.

---

## Features
- Log parsing and event classification  
- Detection of brute-force attacks  
- IP reputation filtering (internal vs external IPs)  
- Port scanning detection  
- Suspicious login behavior detection (success after failed attempts)  
- Interactive log stream visualization  
- Severity-based alert system (HIGH / MEDIUM / LOW)  
- Real-time statistics dashboard (events, IPs, alerts)

---

## Technologies Used
- HTML5  
- CSS3  
- JavaScript   
- DOM manipulation 

---

## Project Structure

detectors/ → brute_force.py, ip_reputation.py, port_scan.py, success_after_fail.py → detects different types of attacks
parser.py → parses logs
alerts.py → generates alerts
app.py → main application
static/ + templates/ → looks like a web interface

---

## How It Works
1. User inputs raw security logs  
2. Logs are parsed into structured events (IP, timestamp, action)  
3. Detection engine analyzes patterns:
   - brute-force attempts
   - port scanning behavior
   - suspicious login sequences
   - external IP activity  
4. Results are displayed in:
   - Alerts panel  
   - Live log stream  
   - Statistics dashboard  

---

## Purpose
This project was built to simulate SOC analyst workflows and demonstrate log analysis, threat detection logic, and frontend security visualization.

---
