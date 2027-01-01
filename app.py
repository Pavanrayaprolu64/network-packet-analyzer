"""Educational packet analyzer. Live capture is opt-in and should be used only on authorized interfaces."""
from __future__ import annotations

import os
import sqlite3
import threading
import csv
import io
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, Response, flash, redirect, render_template, request, url_for

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("PACKET_ANALYZER_DB", ROOT / "packets.db"))
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "local-development-key-change-me")
capture_lock = threading.Lock()
capture_state = {"running": False, "stop": None, "thread": None, "interface": None}


def connect_db():
    """Open a short-lived SQLite connection with named-column row access."""
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init_db():
    """Create the session and metadata tables and the indexes used by the dashboard."""
    with connect_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS capture_sessions (
          id INTEGER PRIMARY KEY, interface_name TEXT NOT NULL, started_at TEXT NOT NULL,
          ended_at TEXT, status TEXT NOT NULL CHECK(status IN ('running','stopped','completed'))
        );
        CREATE TABLE IF NOT EXISTS packet_records (
          id INTEGER PRIMARY KEY, session_id INTEGER REFERENCES capture_sessions(id),
          captured_at TEXT NOT NULL, source_ip TEXT, destination_ip TEXT,
          source_port INTEGER, destination_port INTEGER, protocol TEXT NOT NULL,
          packet_size INTEGER NOT NULL, summary TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_packets_session ON packet_records(session_id);
        CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packet_records(protocol);
        """)


def classify_packet(packet):
    """Return metadata only; packet payloads are deliberately never persisted."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.http import HTTPRequest, HTTPResponse

    ip_layer = packet.getlayer(IP) or packet.getlayer(IPv6)
    src = ip_layer.src if ip_layer else None
    dst = ip_layer.dst if ip_layer else None
    sport = dport = None
    protocol = "OTHER"
    details = []
    if packet.haslayer(TCP):
        layer = packet[TCP]
        sport, dport = int(layer.sport), int(layer.dport)
        protocol = "TCP"
        details.append(f"flags={layer.flags}")
        if packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse):
            protocol = "HTTP (unencrypted)"
            # Intentionally do not extract paths, headers, or bodies: they can hold private data.
    elif packet.haslayer(UDP):
        layer = packet[UDP]
        sport, dport = int(layer.sport), int(layer.dport)
        protocol = "UDP"
        if packet.haslayer(DNS):
            protocol = "DNS"
            question = packet[DNS].qd
            if isinstance(question, DNSQR) and question.qname:
                qname = question.qname.decode("utf-8", "replace").rstrip(".")
                details.append(f"query={qname[:200]}")
    elif packet.haslayer("ARP"):
        protocol = "ARP"
    summary = ", ".join(details) if details else protocol
    return {
        "captured_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "source_ip": src, "destination_ip": dst, "source_port": sport,
        "destination_port": dport, "protocol": protocol,
        "packet_size": len(packet), "summary": summary[:300],
    }


def save_packet(session_id, packet):
    record = classify_packet(packet)
    with connect_db() as db:
        db.execute("""INSERT INTO packet_records
          (session_id,captured_at,source_ip,destination_ip,source_port,destination_port,protocol,packet_size,summary)
          VALUES (:session_id,:captured_at,:source_ip,:destination_ip,:source_port,:destination_port,:protocol,:packet_size,:summary)""",
          {"session_id": session_id, **record})


def available_interfaces():
    """Return the interfaces Scapy can see; an empty list keeps demo mode usable."""
    try:
        from scapy.all import get_if_list
        return get_if_list()
    except Exception:
        return []


def start_capture(interface):
    """Create a session and capture metadata in a background thread, without retaining payloads."""
    from scapy.all import sniff
    stop_event = threading.Event()
    with connect_db() as db:
        cur = db.execute("INSERT INTO capture_sessions(interface_name,started_at,status) VALUES(?,?, 'running')",
                         (interface, datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")))
        session_id = cur.lastrowid

    def handle(packet):
        try:
            save_packet(session_id, packet)
        except Exception as exc:
            app.logger.warning("Skipped packet metadata: %s", exc)

    def run():
        try:
            sniff(iface=interface, prn=handle, store=False, stop_filter=lambda _: stop_event.is_set())
        except Exception:
            app.logger.exception("Capture stopped because packet capture could not continue")
        finally:
            with connect_db() as db:
                db.execute("UPDATE capture_sessions SET ended_at=?,status='stopped' WHERE id=?",
                           (datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"), session_id))
            with capture_lock:
                capture_state.update(running=False, stop=None, thread=None, interface=None)

    thread = threading.Thread(target=run, daemon=True)
    with capture_lock:
        capture_state.update(running=True, stop=stop_event, thread=thread, interface=interface)
    thread.start()


@app.get("/")
def index():
    """Render protocol totals, recent packet metadata, and recent sessions."""
    protocol = request.args.get("protocol", "").strip()
    query = "SELECT * FROM packet_records"
    params = []
    if protocol:
        query += " WHERE protocol = ?"
        params.append(protocol)
    query += " ORDER BY id DESC LIMIT 250"
    with connect_db() as db:
        packets = db.execute(query, params).fetchall()
        stats = db.execute("SELECT protocol,COUNT(*) AS count,SUM(packet_size) AS bytes FROM packet_records GROUP BY protocol ORDER BY count DESC").fetchall()
        sessions = db.execute("SELECT * FROM capture_sessions ORDER BY id DESC LIMIT 10").fetchall()
    return render_template("index.html", packets=packets, stats=stats, sessions=sessions,
                           interfaces=available_interfaces(), state=capture_state, selected=protocol)


@app.get("/export.csv")
def export_csv():
    """Export packet metadata only; never export captured payloads."""
    protocol = request.args.get("protocol", "").strip()
    sql = "SELECT captured_at,source_ip,destination_ip,source_port,destination_port,protocol,packet_size,summary FROM packet_records"
    params = []
    if protocol:
        sql += " WHERE protocol = ?"
        params.append(protocol)
    sql += " ORDER BY id DESC"
    with connect_db() as db:
        rows = db.execute(sql, params).fetchall()
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(["captured_at", "source_ip", "destination_ip", "source_port", "destination_port", "protocol", "packet_size", "summary"])
    writer.writerows([tuple(row) for row in rows])
    return Response(stream.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=packet-metadata.csv"})


@app.post("/capture/start")
def capture_start():
    """Validate an interface and start one live capture session."""
    interface = request.form.get("interface", "").strip()
    choices = available_interfaces()
    if not interface or interface not in choices:
        flash("Choose a listed network interface.", "error")
    elif capture_state["running"]:
        flash("A capture is already running. Stop it before starting another.", "error")
    else:
        try:
            start_capture(interface)
            flash(f"Capture started on {interface}. Stop it when you have enough traffic.", "success")
        except Exception as exc:
            flash(f"Could not start capture: {exc}. On Windows, install Npcap and run with the needed capture permissions.", "error")
    return redirect(url_for("index"))


@app.post("/capture/stop")
def capture_stop():
    """Ask the capture worker to stop after it receives its next packet."""
    with capture_lock:
        stop = capture_state.get("stop")
    if stop:
        stop.set()
        flash("Stop requested. Scapy may finish after the next packet arrives.", "success")
    else:
        flash("No capture is running.", "error")
    return redirect(url_for("index"))


@app.post("/demo")
def demo_data():
    """Insert clearly synthetic packet metadata for safe dashboard demonstrations."""
    sample = [
      ("192.168.1.10","192.168.1.1",53001,53,"DNS",74,"query=example.test"),
      ("192.168.1.10","93.184.216.34",53002,443,"TCP",60,"flags=S"),
      ("192.168.1.1","192.168.1.10",53,53001,"DNS",90,"response (illustrative)"),
      ("192.168.1.10","192.168.1.20",5353,5353,"UDP",96,"multicast example"),
    ]
    now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    with connect_db() as db:
        cur = db.execute("INSERT INTO capture_sessions(interface_name,started_at,ended_at,status) VALUES(?,?,?,'completed')",
                         ("demo (synthetic)", now, now))
        sid = cur.lastrowid
        db.executemany("""INSERT INTO packet_records(session_id,captured_at,source_ip,destination_ip,source_port,destination_port,protocol,packet_size,summary)
                       VALUES(?,?,?,?,?,?,?,?,?)""", [(sid, now, *row) for row in sample])
    flash("Added four clearly labeled synthetic example packets.", "success")
    return redirect(url_for("index"))


@app.post("/history/clear")
def clear_history():
    """Remove local packet and session history from the SQLite database."""
    with connect_db() as db:
        db.execute("DELETE FROM packet_records")
        db.execute("DELETE FROM capture_sessions")
    flash("Local packet history cleared.", "success")
    return redirect(url_for("index"))


init_db()
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
