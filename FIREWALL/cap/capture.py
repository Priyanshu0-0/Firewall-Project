import pyshark
import datetime
import json
import os


APP_PORTS = {
    80: "HTTP",
    443: "HTTPS",
    53: "DNS",
    25: "Email",
    587: "Email",
    465: "Email",
    3306: "MySQL",
    5432: "PostgreSQL",
    27017: "MongoDB",
    22: "SSH",
    21: "FTP",
    3389: "RDP",
    8080: "HTTP-Alt",
    1935: "Streaming",
    19302: "Google-Meet",
    5228: "Google-Services",
}


DOMAIN_APPS = {
    "youtube": "YouTube",
    "netflix": "Netflix",
    "facebook": "Facebook",
    "instagram": "Instagram",
    "twitter": "Twitter",
    "google": "Google",
    "whatsapp": "WhatsApp",
    "zoom": "Zoom",
    "discord": "Discord",
    "spotify": "Spotify",
    "github": "GitHub",
    "stackoverflow": "StackOverflow",
}

LOG_FILE = os.path.join(os.path.dirname(__file__), "../database/traffic_log.json")

def detect_app(packet):
    app = "Unknown"
    src_ip = ""
    dst_ip = ""
    protocol = ""

    try:
        if hasattr(packet, 'ip'):
            src_ip = packet.ip.src
            dst_ip = packet.ip.dst

        if hasattr(packet, 'tcp'):
            protocol = "TCP"
            port = int(packet.tcp.dstport)
            app = APP_PORTS.get(port, "Unknown")

        elif hasattr(packet, 'udp'):
            protocol = "UDP"
            port = int(packet.udp.dstport)
            app = APP_PORTS.get(port, "Unknown")

        if hasattr(packet, 'dns'):
            try:
                dns_name = packet.dns.qry_name.lower()
                for keyword, app_name in DOMAIN_APPS.items():
                    if keyword in dns_name:
                        app = app_name
                        break
            except:
                pass

    except Exception as e:
        pass

    return {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "app": app,
        "action": "allow"
    }

def log_packet(packet_data):
    logs = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r") as f:
            try:
                logs = json.load(f)
            except:
                logs = []

    logs.append(packet_data)

    logs = logs[-500:]

    with open(LOG_FILE, "w") as f:
        json.dump(logs, f, indent=2)

def start_capture():
    print("Starting packet capture... Press Ctrl+C to stop.")
    capture = pyshark.LiveCapture(interface='\\Device\\NPF_{6D06F386-C7A0-4D22-9B4A-C381EFFA0E7E}')

    for packet in capture.sniff_continuously():
        data = detect_app(packet)
        if data["src_ip"]:
            log_packet(data)
            print(f"[{data['timestamp']}] {data['app']} | {data['src_ip']} → {data['dst_ip']} | {data['protocol']}")

if __name__ == "__main__":
    start_capture()