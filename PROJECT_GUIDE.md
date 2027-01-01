# Project walkthrough

This guide follows the project from setup to a finished class demonstration. Work through the stages in order. The current starter already includes the dashboard, SQLite storage, sample records, protocol summaries, and optional Scapy capture.

## Stage 1 — Set up Python

1. Install Python 3.10 or later from the official Python distribution if it is not already installed. During setup, enable adding Python to PATH.
2. Open PowerShell and move into the `network-packet-analyzer` folder.
3. Create an isolated environment with `py -m venv .venv`.
4. Activate it with the command shown in the code block below.
5. Install the listed libraries with `pip install -r requirements.txt`.

Exact PowerShell commands from this project directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

The virtual environment keeps these project dependencies separate from other Python work. If script activation is blocked, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that same PowerShell window and activate again.

## Stage 2 — Run the app and learn its layout

1. Start it with `python app.py`.
2. Open `http://127.0.0.1:5000` in a browser on the same computer.
3. Click **Load synthetic demo**. Those invented rows let you learn the table without inspecting a network.
4. Compare the counts and bytes per protocol. Pick DNS in the protocol menu to see filtering.
5. Click **Clear local history** when you want a clean demonstration.
6. Stop the server with `Ctrl+C` in PowerShell.

`app.py` creates `packets.db` on first run. `capture_sessions` groups rows into one run. `packet_records` stores the time, endpoints, ports, protocol, packet length, and short summary. SQLite is a good first database because it is included with Python and uses one local file.

## Stage 3 — Understand packet parsing

The capture callback receives a Scapy packet. `classify_packet()` checks which protocol layers Scapy decoded, then returns a small dictionary of fields. It checks TCP and UDP, recognizes DNS inside UDP, recognizes ARP, and supports source/destination addresses from IPv4 or IPv6. HTTP is only labeled when the traffic is readable HTTP. HTTPS is encrypted, so the app can show transport metadata but cannot display protected HTTP contents.

Read `classify_packet()` and follow these fields into `save_packet()`. Notice that the code stores metadata only. Payloads can contain private content and credentials, so this project intentionally does not save raw payloads.

## Stage 4 — Try live capture in an authorized lab

1. Use only your own computer, a private lab, or an interface you have explicit permission to monitor.
2. On Windows, install Npcap from its official source; Scapy uses it for packet capture. Follow the Npcap installation defaults appropriate to your machine.
3. Start the app. If interface listing or capture fails, close the app, reopen PowerShell with the capture permissions your Npcap setup requires, activate `.venv`, and run it again.
4. Pick a familiar active interface. For a first trial, use loopback if listed; otherwise use your own active Wi-Fi/Ethernet interface only on your own device.
5. Start capture, generate a small amount of ordinary traffic on your own machine, then stop capture.
6. Inspect the stored metadata and clear the history when finished.

Keep a capture short. DNS query names can reveal browsing activity even though DNS payloads are not stored. Do not publish a database or PCAP that contains private traffic. This app does not export PCAP today.

## Stage 5 — Know how the live capture works

`/capture/start` validates the chosen interface against Scapy's current interface list. `start_capture()` makes a session record, then launches Scapy `sniff()` in a background thread with `store=False`, so Scapy does not retain an in-memory packet list. For each packet, `handle()` extracts metadata and inserts one row. `/capture/stop` sets a stop event. Scapy checks the stop callback when packets arrive, so stopping may take until the next packet. The worker marks the session stopped when it exits.

For a stronger version, replace the event callback stop behavior with a capture mechanism that can reliably interrupt an idle interface, add a maximum duration and packet count, and display capture errors as a session status. Keep these limits visible in the interface.

## Stage 6 — Make a project demonstration

Use this short presentation flow:

1. State the goal: show packet-level network learning with metadata in a local dashboard.
2. Point out the safety notice and metadata-only storage choice.
3. Load synthetic demo rows and explain source, destination, protocol, size, and DNS query name.
4. Filter to DNS and explain that DNS maps names to addresses; mention encrypted DNS exists.
5. Show the session table and explain how it groups records.
6. Explain the live-capture setup and show it only on your authorized lab interface.
7. Close with the limitation: HTTPS content is encrypted and the capture sees only packets visible to the chosen interface.

## Stage 7 — Finish the next project milestones

The provided app is a working MVP. For a more complete course submission, implement and document these items one at a time:

1. **Capture bounds:** add configurable maximum duration and packet count; stop automatically at either limit.
2. **Better session state:** persist an error reason, packet count, and end time, then show them in session history.
3. **More filters:** add source IP, destination IP, port, and text search using SQL parameters (never concatenate user input into SQL).
4. **Metadata CSV export:** implemented at `/export.csv`; it exports metadata columns only and can honor the selected protocol filter.
5. **Protocol details:** show TCP flags and DNS type/response status in separate columns with strict length limits.
6. **Charts:** graph packet counts by protocol and packet volume over time, using aggregated metadata only.
7. **Automated checks:** add unit tests for classification using hand-built synthetic Scapy packets, route tests for filters and CSV export, and database schema checks. Keep all fixtures synthetic; no real captures are needed.
8. **Documentation and screenshots:** record Python/Scapy/Flask versions, setup steps, limitations, sample outputs, and a short authorized-lab demonstration.

Do not put a public deployment online as-is. The built-in Flask server is intended for local classroom use and does not include authentication or production security controls.


