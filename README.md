# Network Packet Analyzer

A local educational dashboard for learning packet metadata and basic protocol analysis. It has a synthetic demo mode and opt-in live capture. It stores packet metadata in SQLite and does not save raw packet payloads.

## 1. Prepare

Use Python 3.10 or newer. Open PowerShell in this folder and run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate again. This changes policy only for that PowerShell process.

## 2. Start the dashboard

```powershell
python app.py
```

Open http://127.0.0.1:5000. Choose **Load synthetic demo** first to explore the table and protocol counts without capturing traffic.

## 3. Configure live capture (Windows)

Install Npcap from its official site. Scapy's current Windows instructions recommend leaving **WinPcap API-compatible Mode** unchecked. If your Npcap installation is restricted to administrators, start PowerShell as Administrator before running the app. Select an interface belonging to your own device or authorized lab, capture briefly, and press **Stop capture**. Never capture a network you do not own or have explicit permission to monitor.

The interface list is supplied by Scapy. If you see `winpcap is not installed`, install or repair Npcap, restart Windows if requested, and restart the app. If capture fails, check that the chosen interface is active and the app has the permissions configured for Npcap. HTTPS payloads remain encrypted; this app does not decrypt them.

## Project map

- `app.py`: Flask routes, Scapy metadata extraction, and SQLite persistence.
- `templates/index.html`: dashboard and controls.
- `static/style.css`: responsive styling.
- `packets.db`: created locally on first run; ignored by Git.
- `PROJECT_GUIDE.md`: detailed development and demonstration walkthrough.

## What is stored

Capture session start/end and interface, plus packet timestamp, addresses, ports, protocol label, size, and a short summary. No full payload, HTTP headers, URL paths, cookies, or credentials are persisted. DNS query names can still reveal browsing activity, so protect and clear history on shared devices. CSV files and root-level screenshots are ignored by Git so live capture data is not accidentally published.

## Supported packet labels

- **TCP:** addresses, ports, packet size, and TCP flags.
- **UDP:** addresses, ports, and packet size.
- **DNS:** recognized DNS queries, including a bounded query-name summary when Scapy decodes it.
- **ARP:** protocol label and packet size.
- **HTTP (unencrypted):** identified only when Scapy decodes an HTTP request or response. The app does not save HTTP headers or bodies.
- **OTHER:** packets not classified by the current protocol checks.

Both IPv4 and IPv6 address layers are supported. Counts and byte totals are shown by label. The dashboard has a protocol filter and metadata CSV export; CSV export can use the currently selected protocol filter.

## Manual live-capture result

During one user-run capture on the local Wi-Fi interface, the app recorded 385 metadata rows totaling 189,428 bytes:

| Protocol label | Packets | Bytes |
| --- | ---: | ---: |
| TCP | 283 | 168,116 |
| DNS | 36 | 5,017 |
| OTHER | 36 | 3,113 |
| UDP | 24 | 12,876 |
| ARP | 6 | 306 |

This is a sample manual run, not a benchmark. The 443 destination-port traffic was labeled TCP; the app does not decrypt HTTPS.

## Screenshots and video

For a public README screenshot, capture the dashboard using **synthetic demo data** so the image does not disclose live addresses or DNS names. Save it as `screenshots/dashboard-demo.png` and add this Markdown below:

```markdown
![Dashboard showing synthetic packet records](screenshots/dashboard-demo.png)
```

For a short demonstration video, show setup briefly, load synthetic data, demonstrate the protocol filter and CSV export, explain the packet fields, then show live capture only if you have authorization. Do not include live IP addresses, DNS names, credentials, or other private traffic in a public recording.

## Before sharing

The built-in Flask server is intended for local learning. Do not expose it to a public network. Add automated checks with synthetic Scapy packets and review all screenshots and files before making a GitHub repository public. `packets.db`, virtual environments, `.env`, CSV exports, and root-level screenshots are excluded by `.gitignore`.
