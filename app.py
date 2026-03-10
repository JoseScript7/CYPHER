"""
PROBE — Network Forensic Attribution Tool
Main Flask Application with REST API and WebSocket support.

Usage:
  python app.py                    # Simulation mode (default)
  python app.py --mode live        # Live capture mode (requires admin)
  python app.py --mode simulate    # Explicit simulation mode
  python app.py --interface eth0   # Specify capture interface
"""

import sys
import os
import argparse
import threading
import time
from datetime import datetime

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO

# Add microservices paths to sys.path for unified demo runner
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.append(os.path.join(BASE_DIR, "services", "sensor-service", "src"))
sys.path.append(os.path.join(BASE_DIR, "services", "identity-service", "src"))
sys.path.append(os.path.join(BASE_DIR, "services", "detection-engine", "src"))
sys.path.append(os.path.join(BASE_DIR, "services", "active-defense-service", "src"))
sys.path.append(os.path.join(BASE_DIR, "services", "investigation-service", "src"))

from sensor import NetworkSensor
from fingerprint import DeviceFingerprinter
from attribution import AttributionEngine
from behavior import BehaviorAnalyzer
from threat_score import ThreatScorer
from reputation import ReputationService
from forensic_report import ForensicReportGenerator
from simulate import TrafficSimulator
from honeypot import AIDeceptionEngine

# =============================================================================
# App Initialization
# =============================================================================

app = Flask(__name__, static_folder="frontend", static_url_path="")
CORS(app, resources={r"/api/*": {"origins": "*"}})
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# =============================================================================
# Core Engine Initialization
# =============================================================================

sensor = None
fingerprinter = None
attribution = None
behavior = None
threat_scorer = None
reputation = None
report_gen = None
simulator = None
capture_mode = "simulate"
honeypot = None


def init_engine(mode="simulate", interface=None):
    """Initialize all PROBE engine layers."""
    global sensor, fingerprinter, attribution, behavior
    global threat_scorer, reputation, report_gen, simulator, capture_mode, honeypot

    capture_mode = mode
    print(f"\n{'='*60}")
    print(f"  PROBE — Network Forensic Attribution Tool")
    print(f"  Mode: {mode.upper()}")
    print(f"  Time: {datetime.now().isoformat()}")
    print(f"{'='*60}\n")

    # Layer 1: Sensor
    sensor = NetworkSensor(mode=mode, interface=interface)

    # Layer 2: Fingerprinter
    fingerprinter = DeviceFingerprinter()

    # Layer 3: Attribution Engine
    attribution = AttributionEngine(fingerprinter)

    # Layer 4: Behavior Analyzer
    behavior = BehaviorAnalyzer(fingerprinter, attribution)

    # Layer 5: Threat Scorer
    threat_scorer = ThreatScorer(fingerprinter, behavior, attribution)

    # Reputation Service
    reputation = ReputationService()

    # Forensic Report Generator
    report_gen = ForensicReportGenerator(fingerprinter, attribution, behavior, threat_scorer, reputation)

    # AI Deception Engine
    honeypot = AIDeceptionEngine(auto_deploy=True)

    # Register processing pipeline callback
    def packet_pipeline(packet_data):
        """Process each packet through all layers."""
        fingerprinter.process_packet(packet_data)
        attribution.process_packet(packet_data)
        behavior.process_packet(packet_data)

        # Check if packet interacts with honeypot traps
        if honeypot:
            detection = honeypot.check_packet(packet_data)
            if detection:
                try:
                    socketio.emit('honeypot_detection', detection)
                except:
                    pass

        # Emit real-time events via WebSocket
        try:
            socketio.emit("new_packet", {
                "src_ip": packet_data.get("src_ip"),
                "dst_ip": packet_data.get("dst_ip"),
                "src_port": packet_data.get("src_port"),
                "dst_port": packet_data.get("dst_port"),
                "protocol": packet_data.get("protocol"),
                "size": packet_data.get("size"),
                "timestamp": packet_data.get("timestamp")
            })
        except:
            pass

    sensor.register_callback(packet_pipeline)
    app.config["packet_pipeline"] = packet_pipeline

    # Start honeypot bait injection (fake camera traffic)
    honeypot.start_bait_injection(packet_pipeline, interval=4.0)

    # Start sensor
    sensor.start()

    # Start simulation if in simulate mode
    if mode == "simulate":
        # Initialize simulator for demo data (but keep it quiet until user scripts run)
        simulator = TrafficSimulator(sensor)
        # simulator.start_background_traffic() # DISABLED: User wants a clean dashboard
        # Start attack scenario after 5 seconds (DISABLED for user's clean live demo)
        # def delayed_attack():
        #     time.sleep(5)
        #     if simulator and simulator.running:
        #         simulator.start_attack_scenario("full_demo")
        # threading.Thread(target=delayed_attack, daemon=True).start()

    # Start periodic alert emission
    def emit_alerts_periodically():
        last_count = 0
        while True:
            time.sleep(1.5)
            try:
                alerts = behavior.get_alerts()
                if len(alerts) > last_count:
                    new_alerts = alerts[last_count:]
                    for alert in new_alerts:
                        socketio.emit("new_alert", alert)
                    last_count = len(alerts)

                # Recalculate scores periodically
                threat_scorer.calculate_scores()

                # Emit device updates
                socketio.emit("device_update", {
                    "count": fingerprinter.get_device_count(),
                    "timestamp": datetime.now().isoformat()
                })
            except:
                pass

    threading.Thread(target=emit_alerts_periodically, daemon=True).start()

    print("[PROBE] All layers initialized successfully")


# =============================================================================
# API Routes
# =============================================================================

@app.route("/")
def serve_index():
    """Serve the frontend dashboard."""
    return send_from_directory("frontend", "index.html")


@app.route("/<path:path>")
def serve_static(path):
    """Serve static frontend files."""
    return send_from_directory("frontend", path)


# --- Device APIs ---

@app.route("/api/devices")
def api_devices():
    """Get all discovered devices with fingerprint data."""
    devices = fingerprinter.get_all_devices()
    # Enrich with threat scores
    for device in devices:
        score = threat_scorer.get_score(device["mac"])
        device["threat_score"] = score.get("score", 0)
        device["risk_level"] = score.get("risk_level", "SAFE")
        device["is_blocked"] = score.get("is_blocked", False)
    return jsonify(devices)


@app.route("/api/device/<mac>")
def api_device_detail(mac):
    """Get detailed info for a specific device."""
    mac = mac.upper().replace("-", ":")
    device = fingerprinter.get_device(mac)
    if not device:
        return jsonify({"error": "Device not found"}), 404

    score = threat_scorer.get_score(mac)
    attribution_data = None
    for ip in device.get("ips", []):
        attr = attribution.attribute_internal_ip(ip)
        if attr:
            attribution_data = attr
            break

    sessions = [s for s in attribution.get_sessions() if s["src_mac"] == mac or s.get("dst_mac") == mac]
    alerts = [a for a in behavior.get_alerts() if a.get("src_mac") == mac]

    return jsonify({
        "device": device,
        "threat_score": score,
        "attribution": attribution_data,
        "sessions": sessions[:20],
        "alerts": alerts[:20],
    })


# --- Connection APIs ---

@app.route("/api/connections")
def api_connections():
    """Get all connection records."""
    limit = request.args.get("limit", 200, type=int)
    connections = attribution.get_all_connections(limit)
    return jsonify(connections)


@app.route("/api/sessions")
def api_sessions():
    """Get reconstructed sessions."""
    sessions = attribution.get_sessions()
    return jsonify(sessions)


@app.route("/api/attack-paths")
def api_attack_paths():
    """Get attack path graph data."""
    paths = attribution.get_attack_paths()
    chains = attribution.get_lateral_movement_chains()
    return jsonify({"paths": paths, "lateral_chains": chains})


# --- Alert APIs ---

@app.route("/api/alerts")
def api_alerts():
    """Get current alerts."""
    severity = request.args.get("severity")
    limit = request.args.get("limit", 100, type=int)
    alerts = behavior.get_alerts(severity=severity, limit=limit)
    return jsonify(alerts)


@app.route("/api/alerts/<int:alert_id>/dismiss", methods=["POST"])
def api_dismiss_alert(alert_id):
    """Dismiss an alert."""
    success = behavior.dismiss_alert(alert_id)
    return jsonify({"success": success})


# --- Timeline API ---

@app.route("/api/timeline")
def api_timeline():
    """Get attack timeline events."""
    limit = request.args.get("limit", 200, type=int)
    timeline = behavior.get_timeline(limit)
    return jsonify(timeline)


# --- Stats API ---

@app.route("/api/stats")
def api_stats():
    """Get summary statistics."""
    stats = threat_scorer.get_stats()
    sensor_stats = sensor.get_stats()
    stats["sensor"] = sensor_stats
    stats["mode"] = capture_mode
    return jsonify(stats)


# --- Threat Score APIs ---

@app.route("/api/scores")
def api_scores():
    """Get all device threat scores."""
    scores = threat_scorer.calculate_scores()
    return jsonify(scores)


# --- Blocking APIs ---

@app.route("/api/block", methods=["POST"])
def api_block_device():
    """Block/quarantine a device."""
    data = request.get_json()
    mac = data.get("mac")
    ip = data.get("ip")
    reason = data.get("reason", "Manual block from dashboard")
    result = threat_scorer.block_device(mac=mac, ip=ip, reason=reason)

    if result["success"]:
        socketio.emit("device_blocked", result["record"])
    return jsonify(result)


@app.route("/api/unblock", methods=["POST"])
def api_unblock_device():
    """Unblock a device."""
    data = request.get_json()
    mac = data.get("mac")
    result = threat_scorer.unblock_device(mac)
    return jsonify(result)


@app.route("/api/block-log")
def api_block_log():
    """Get block/quarantine log."""
    return jsonify(threat_scorer.get_block_log())


# --- Reputation API ---

@app.route("/api/reputation/<ip>")
def api_reputation(ip):
    """Get IP reputation and geolocation."""
    result = reputation.lookup(ip)
    return jsonify(result)


# --- Forensic Report APIs ---

@app.route("/api/report/<mac>")
def api_forensic_report(mac):
    """Generate DFIR forensic report for a device."""
    mac = mac.upper().replace("-", ":")
    report = report_gen.generate_incident_report(target_mac=mac)
    return jsonify(report)


@app.route("/api/report/network")
def api_network_report():
    """Generate network summary report."""
    report = report_gen.generate_network_summary_report()
    return jsonify(report)


# --- Honeypot APIs ---

@app.route("/api/honeypot/status")
def api_honeypot_status():
    """Get honeypot status including active traps and detections."""
    if not honeypot:
        return jsonify({"traps": [], "detections": [], "canary_tokens": []})
    return jsonify(honeypot.get_status())


@app.route("/api/honeypot/detections")
def api_honeypot_detections():
    """Get all AI scout detections."""
    if not honeypot:
        return jsonify([])
    return jsonify(honeypot.detections)


@app.route("/api/honeypot/deploy", methods=["POST"])
def api_honeypot_deploy():
    """Deploy a new honeypot trap."""
    if not honeypot:
        return jsonify({"error": "Honeypot not initialized"}), 500
    data = request.get_json()
    trap_type = data.get("type", "ssh")
    result = honeypot.deploy_trap(trap_type)
    if result.get("success"):
        socketio.emit("honeypot_update", honeypot.get_status())
    return jsonify(result)


@app.route("/api/honeypot/bait/start", methods=["POST"])
def api_honeypot_bait_start():
    """Start bait packet injection."""
    if not honeypot:
        return jsonify({"error": "Honeypot not initialized"}), 500
    pipeline = app.config.get("packet_pipeline")
    if pipeline:
        honeypot.start_bait_injection(pipeline, interval=3.0)
    return jsonify({"success": True, "message": "Bait injection started"})


@app.route("/api/honeypot/bait/stop", methods=["POST"])
def api_honeypot_bait_stop():
    """Stop bait packet injection."""
    if not honeypot:
        return jsonify({"error": "Honeypot not initialized"}), 500
    honeypot.stop_bait_injection()
    return jsonify({"success": True, "message": "Bait injection stopped"})


@app.route("/api/honeypot/simulate_detection", methods=["POST"])
def api_honeypot_simulate():
    """Simulate an AI scout detection for demo."""
    if not honeypot:
        return jsonify({"error": "Honeypot not initialized"}), 500
    detection = honeypot.simulate_detection()
    if detection:
        socketio.emit("honeypot_detection", detection)
        return jsonify({"success": True, "detection": detection})
    return jsonify({"success": False, "error": "No active traps to simulate"})


@app.route("/api/honeypot/profiles")
def api_honeypot_profiles():
    """Get attacker profiles built by the AI."""
    if not honeypot:
        return jsonify([])
    return jsonify(list(honeypot.attacker_profiles.values()))


@app.route("/api/honeypot/evidence")
def api_honeypot_evidence():
    """Get collected evidence items."""
    if not honeypot:
        return jsonify([])
    return jsonify(honeypot.evidence[-30:])


@app.route("/api/honeypot/predictions")
def api_honeypot_predictions():
    """Get AI predictions."""
    if not honeypot:
        return jsonify([])
    return jsonify(honeypot.ai_predictions[-20:])


# --- Sensor Control APIs ---

@app.route("/api/sensor/stats")
def api_sensor_stats():
    """Get sensor statistics."""
    return jsonify(sensor.get_stats())


@app.route("/api/packets")
def api_recent_packets():
    """Get recent captured packets."""
    count = request.args.get("count", 50, type=int)
    packets = sensor.get_recent_packets(count)
    return jsonify(packets)


# --- Simulation / Ingestion API ---

@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    """Ingest packet from external agent/simulator (Used when Npcap is unavailable)."""
    data = request.get_json()
    pipeline = app.config.get("packet_pipeline")
    if pipeline and data:
        pipeline(data)
    return jsonify({"success": True})

@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    """Trigger an attack simulation scenario on demand."""
    if capture_mode != "simulate" or not simulator:
        return jsonify({"error": "Simulation only available in simulate mode"}), 400
    data = request.get_json()
    scenario = data.get("scenario", "full_demo")
    valid = ["full_demo", "port_scan", "brute_force", "lateral_movement",
             "data_exfiltration", "dns_tunneling", "c2_beaconing"]
    if scenario not in valid:
        return jsonify({"error": f"Unknown scenario. Valid: {valid}"}), 400

    simulator.start_attack_scenario(scenario)
    return jsonify({"success": True, "scenario": scenario, "message": f"Scenario '{scenario}' launched"})


@app.route("/api/simulate/stop", methods=["POST"])
def api_simulate_stop():
    """Stop the running simulation."""
    if capture_mode != "simulate" or not simulator:
        return jsonify({"error": "No simulation running"}), 400
    simulator.stop()
    return jsonify({"success": True, "message": "Simulation stopped"})


@app.route("/api/simulate/start", methods=["POST"])
def api_simulate_start():
    """Restart background simulation traffic."""
    if capture_mode != "simulate" or not simulator:
        return jsonify({"error": "Simulation mode required"}), 400
    if not simulator.running:
        simulator.start_background_traffic()
    return jsonify({"success": True, "message": "Simulation started"})


@app.route("/api/simulate/status", methods=["GET"])
def api_simulate_status():
    """Get simulation status."""
    running = simulator.running if simulator else False
    return jsonify({"running": running, "mode": capture_mode})


@app.route("/api/reset", methods=["POST"])
def api_reset():
    """Reset all engines and clear dashboard data. Essential for live capture."""
    fingerprinter.reset()
    attribution.reset()
    behavior.reset()
    
    # Also reset sensor buffer and stats
    sensor.packet_buffer = []
    sensor.stats = {
        "packets_captured": 0,
        "bytes_captured": 0,
        "start_time": datetime.now().isoformat(),
        "protocols": defaultdict(int)
    }
    
    # Emit reset signal to connected clients
    socketio.emit("reset_dashboard")
    return jsonify({"success": True, "message": "All engines reset"})


# =============================================================================
# WebSocket Events
# =============================================================================

@socketio.on("connect")
def handle_connect():
    print("[WS] Client connected")
    socketio.emit("system_info", {
        "mode": capture_mode,
        "started": sensor.stats.get("start_time"),
        "message": "Connected to PROBE Engine"
    })


@socketio.on("disconnect")
def handle_disconnect():
    print("[WS] Client disconnected")


@socketio.on("request_stats")
def handle_stats_request():
    stats = threat_scorer.get_stats()
    socketio.emit("stats_update", stats)


# =============================================================================
# Main Entry Point
# =============================================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PROBE — Network Forensic Attribution Tool")
    parser.add_argument("--mode", choices=["live", "simulate"], default="simulate",
                        help="Capture mode: live (real captures) or simulate (demo data)")
    parser.add_argument("--interface", type=str, default=None,
                        help="Network interface for live capture (e.g., eth0, Wi-Fi)")
    parser.add_argument("--host", type=str, default="0.0.0.0",
                        help="Host to bind to")
    parser.add_argument("--port", type=int, default=5000,
                        help="Port to run on")

    args = parser.parse_args()

    # Initialize the engine
    init_engine(mode=args.mode, interface=args.interface)

    print(f"\n[PROBE] Dashboard: http://localhost:{args.port}")
    print(f"[PROBE] API: http://localhost:{args.port}/api/stats\n")

    # Run the server
    socketio.run(app, host=args.host, port=args.port, debug=False, allow_unsafe_werkzeug=True)

