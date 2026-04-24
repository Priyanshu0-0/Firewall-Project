from flask import Flask, jsonify, request
from flask_cors import CORS
from collections import Counter
import json
import os
import datetime

app = Flask(__name__)
CORS(app)

LOG_FILE = os.path.join(os.path.dirname(__file__), "../database/traffic_log.json")
RULES_FILE = os.path.join(os.path.dirname(__file__), "../database/rules.json")
HOSTS_FILE = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "drivers", "etc", "hosts")

# App to IP ranges
APP_IPS = {
    "YouTube": "142.250.0.0/15",
    "Facebook": "31.13.24.0/21",
    "Instagram": "31.13.24.0/21",
    "Netflix": "198.38.96.0/19",
    "Twitter": "104.244.42.0/24",
}

# App to domains
APP_DOMAINS = {
    "YouTube": ["youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be"],
    "Facebook": ["facebook.com", "www.facebook.com", "m.facebook.com"],
    "Instagram": ["instagram.com", "www.instagram.com"],
    "Netflix": ["netflix.com", "www.netflix.com"],
    "Twitter": ["twitter.com", "www.twitter.com", "x.com", "www.x.com"],
    "Discord": ["discord.com", "www.discord.com"],
    "Spotify": ["spotify.com", "www.spotify.com", "open.spotify.com"],
    "Reddit": ["reddit.com", "www.reddit.com", "old.reddit.com"],
}

def detect_anomalies(logs):
    anomalies = []
    now = datetime.datetime.now()

    recent = []
    for entry in logs:
        try:
            entry_time = datetime.datetime.strptime(entry["timestamp"], "%Y-%m-%d %H:%M:%S")
            if (now - entry_time).seconds <= 60:
                recent.append(entry)
        except:
            pass

    if not recent:
        return anomalies

    ip_counts = Counter(entry["src_ip"] for entry in recent if entry["src_ip"])
    for ip, count in ip_counts.items():
        if count >= 50:
            anomalies.append({
                "type": "HIGH_TRAFFIC",
                "severity": "HIGH",
                "message": f"Suspicious activity from {ip} — {count} packets in 60 seconds",
                "ip": ip,
                "timestamp": now.strftime("%Y-%m-%d %H:%M:%S")
            })

    blocked = [e for e in recent if e.get("action") == "block"]
    if len(blocked) >= 20:
        anomalies.append({
            "type": "BLOCK_SPIKE",
            "severity": "MEDIUM",
            "message": f"Block spike detected — {len(blocked)} blocked packets in 60 seconds",
            "ip": None,
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S")
        })

    unknown = [e for e in recent if e.get("app") == "Unknown"]
    if len(unknown) >= 30:
        anomalies.append({
            "type": "UNKNOWN_TRAFFIC",
            "severity": "MEDIUM",
            "message": f"High volume of unidentified traffic — {len(unknown)} unknown packets in 60 seconds",
            "ip": None,
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S")
        })

    if len(recent) > 10:
        ip_destinations = {}
        for entry in recent:
            src = entry.get("src_ip")
            dst = entry.get("dst_ip")
            if src and dst:
                if src not in ip_destinations:
                    ip_destinations[src] = set()
                ip_destinations[src].add(dst)
        for ip, destinations in ip_destinations.items():
            if len(destinations) >= 15:
                anomalies.append({
                    "type": "PORT_SCAN",
                    "severity": "HIGH",
                    "message": f"Possible port scan from {ip} — connecting to {len(destinations)} different destinations",
                    "ip": ip,
                    "timestamp": now.strftime("%Y-%m-%d %H:%M:%S")
                })

    return anomalies

def block_domain(domain, rule_name):
    try:
        with open(HOSTS_FILE, "r") as f:
            content = f.read()
        if domain in content:
            return
        with open(HOSTS_FILE, "a") as f:
            f.write(f"\n0.0.0.0 {domain} # NetGuard:{rule_name}")
        print(f"[DNS BLOCK] Blocked domain: {domain}")
    except Exception as e:
        print(f"[DNS BLOCK ERROR] {e}")

def unblock_domain(domain):
    try:
        with open(HOSTS_FILE, "r") as f:
            lines = f.readlines()
        lines = [l for l in lines if domain not in l]
        with open(HOSTS_FILE, "w") as f:
            f.writelines(lines)
        print(f"[DNS UNBLOCK] Unblocked domain: {domain}")
    except Exception as e:
        print(f"[DNS UNBLOCK ERROR] {e}")

def block_ip_windows(ip, rule_name):
    try:
        os.system(f'netsh advfirewall firewall add rule name="{rule_name}" dir=out action=block remoteip={ip}')
        os.system(f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip}')
        print(f"[FIREWALL] Blocked IP: {ip}")
    except Exception as e:
        print(f"[FIREWALL ERROR] {e}")

def unblock_ip_windows(rule_name):
    try:
        os.system(f'netsh advfirewall firewall delete rule name="{rule_name}"')
        print(f"[FIREWALL] Unblocked rule: {rule_name}")
    except Exception as e:
        print(f"[FIREWALL ERROR] {e}")

def read_logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r") as f:
            try:
                return json.load(f)
            except:
                return []
    return []

def read_rules():
    if os.path.exists(RULES_FILE):
        with open(RULES_FILE, "r") as f:
            try:
                return json.load(f)
            except:
                return []
    return []

def save_rules(rules):
    with open(RULES_FILE, "w") as f:
        json.dump(rules, f, indent=2)

def apply_rules(logs, rules):
    result = []
    current_hour = datetime.datetime.now().hour

    for entry in logs:
        action = "allow"
        matched_rule = None

        for rule in rules:
            if rule.get("type") == "app" and rule.get("app") == entry.get("app"):
                action = rule.get("action", "allow")
                matched_rule = rule.get("name", "App Rule")
            elif rule.get("type") == "time":
                start = rule.get("start_hour", 0)
                end = rule.get("end_hour", 24)
                if start <= current_hour < end:
                    if rule.get("app") == entry.get("app") or rule.get("app") == "all":
                        action = rule.get("action", "allow")
                        matched_rule = rule.get("name", "Time Rule")
            elif rule.get("type") == "ip" and rule.get("ip") == entry.get("src_ip"):
                action = rule.get("action", "allow")
                matched_rule = rule.get("name", "IP Rule")

        entry["action"] = action
        entry["matched_rule"] = matched_rule
        result.append(entry)

    return result

@app.route("/api/traffic", methods=["GET"])
def get_traffic():
    logs = read_logs()
    rules = read_rules()
    processed = apply_rules(logs, rules)
    return jsonify(processed[-100:])

@app.route("/api/rules", methods=["GET"])
def get_rules():
    return jsonify(read_rules())

@app.route("/api/rules", methods=["POST"])
def add_rule():
    rule = request.json
    rules = read_rules()
    rule["id"] = str(len(rules) + 1)
    rules.append(rule)
    save_rules(rules)

    try:
        if rule.get("type") == "ip":
            rule_name = f"CFS_BLOCK_{rule.get('ip')}"
            block_ip_windows(rule.get("ip"), rule_name)

        elif rule.get("type") == "app":
            app_name = rule.get("app")
            rule_name = f"CFS_BLOCK_{app_name}"

            ip_range = APP_IPS.get(app_name)
            if ip_range:
                block_ip_windows(ip_range, rule_name)

            domains = APP_DOMAINS.get(app_name, [])
            for domain in domains:
                block_domain(domain, rule_name)
    except Exception as e:
        print(f"[BLOCK ERROR] {e}")

    return jsonify({"status": "ok", "rule": rule})

@app.route("/api/rules/<rule_id>", methods=["DELETE"])
def delete_rule(rule_id):
    rules = read_rules()
    rule = next((r for r in rules if r.get("id") == rule_id), None)

    if rule:
        try:
            if rule.get("type") == "ip":
                rule_name = f"CFS_BLOCK_{rule.get('ip')}"
                unblock_ip_windows(rule_name)

            elif rule.get("type") == "app":
                app_name = rule.get("app")
                rule_name = f"CFS_BLOCK_{app_name}"
                unblock_ip_windows(rule_name)

                domains = APP_DOMAINS.get(app_name, [])
                for domain in domains:
                    unblock_domain(domain)
        except Exception as e:
            print(f"[UNBLOCK ERROR] {e}")

    rules = [r for r in rules if r.get("id") != rule_id]
    save_rules(rules)
    return jsonify({"status": "ok"})

@app.route("/api/anomalies", methods=["GET"])
def get_anomalies():
    logs = read_logs()
    rules = read_rules()
    processed = apply_rules(logs, rules)
    anomalies = detect_anomalies(processed)
    return jsonify(anomalies)

@app.route("/api/stats", methods=["GET"])
def get_stats():
    logs = read_logs()
    rules = read_rules()
    processed = apply_rules(logs, rules)

    total = len(processed)
    blocked = len([x for x in processed if x["action"] == "block"])
    allowed = total - blocked

    app_counts = {}
    for entry in processed:
        a = entry.get("app", "Unknown")
        app_counts[a] = app_counts.get(a, 0) + 1

    return jsonify({
        "total": total,
        "blocked": blocked,
        "allowed": allowed,
        "app_counts": app_counts
    })

if __name__ == "__main__":
    app.run(debug=True, port=5000)