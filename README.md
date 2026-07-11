# AI-Powered Intrusion Detection System (IDS)

Production-ready Python IDS that captures live network traffic, extracts flow features, runs ML inference with your pre-trained XGBoost model, generates severity-ranked alerts, blocks malicious IPs, and visualizes everything in a Streamlit dashboard.

## Features

- **Live packet capture** via Scapy (Wi-Fi / Ethernet / Loopback)
- **Real-time feature extraction** grouped by 5-tuple flows
- **ML inference** using `model.pkl`, `preprocessor.pkl`, `feature_columns.pkl`
- **Attack classification** with severity levels (Critical → Low)
- **Automatic IP blocking** (Windows `netsh` / Linux `iptables`)
- **Interactive Flask dashboard** with live charts, controls, and dark UI
- **Auto-refresh** dashboard every 10 seconds

## Project Structure

```
AI_IDS_Project/
├── src/
│   ├── utils/          # Logging, packet capture, bootstrap
│   ├── features/       # Feature extraction & preprocessing
│   ├── models/         # Model predictor
│   └── detection/      # Detection engine, blocker, storage
├── dashboard/          # Streamlit UI
├── config/             # YAML configuration
├── models/             # Trained ML artifacts
├── blocklist/          # Persisted blocked IPs
├── logs/               # Alert logs
├── tests/              # Unit tests
├── main.py             # CLI entry point
├── run.py              # Install / run / test helper
├── run.bat / run.sh    # Deployment scripts
└── requirements.txt
```

## Installation

### Prerequisites

- Python 3.9+
- **Windows:** [Npcap](https://nmap.org/npcap/) (run installer with "WinPcap API-compatible Mode")
- **Linux:** `libpcap` + capture permissions (`sudo` or capabilities)
- **Admin/root** required for packet capture and firewall blocking

### Setup

```bash
cd AI_IDS_Project
pip install -r requirements.txt
```

Place your trained artifacts in `models/`:

- `model.pkl`
- `preprocessor.pkl` (optional — auto-generated if missing)
- `feature_columns.pkl` (optional — auto-generated if missing)

## Usage

### Quick start (recommended)

```bash
python run.py --all
```

### Run detection only

```bash
python run.py --run
```

### Run tests

```bash
python run.py --test
```

### CLI options (`main.py`)

```bash
python main.py --interface "Wi-Fi" --continuous --dashboard
python main.py --duration 60 --interface eth0
python main.py --config config/config.yaml
```

### Windows / Linux scripts

```bash
# Windows
run.bat

# Linux
chmod +x run.sh
./run.sh
```

### Dashboard

Open: [http://localhost:5000](http://localhost:5000)

- View alert statistics and charts
- Start/Stop engine from sidebar
- Select capture interface
- Unblock IPs

## Configuration

Edit `config/config.yaml`:

| Section | Key | Description |
|---------|-----|-------------|
| `network` | `interface` | Capture interface (e.g. `Wi-Fi`, `eth0`) |
| `network` | `capture_duration` | Seconds per capture window |
| `ml` | `confidence_threshold` | Minimum confidence for alerts (default `0.7`) |
| `blocking` | `enabled` | Enable firewall blocking |
| `blocking` | `auto_block_critical` | Auto-block Critical severity |
| `dashboard` | `port` | Flask port (default `5000`) |
| `logging` | `file` | Alert log path |

## Attack Types & Severity

| Severity | Confidence |
|----------|------------|
| Critical | > 90% |
| High | > 80% |
| Medium | > 70% |
| Low | > 60% |

Attack types: Port Scan, SYN Flood, SSH Brute Force, Web Attack, ICMP Tunneling, DoS, Suspicious Traffic.

## Troubleshooting

### Packet capture fails

- Run terminal as **Administrator** (Windows) or with **sudo** (Linux)
- Verify Npcap is installed (Windows)
- List interfaces: `python -c "from src.utils.packet_capture import list_interfaces; print(list_interfaces())"`

### Model load error (`No module named 'xgboost'`)

```bash
pip install xgboost scikit-learn joblib
```

### Firewall blocking fails

- Requires elevated privileges
- IPs are still recorded in `blocklist/blocked_ips.txt`

### No alerts appearing

- Ensure traffic is flowing on the selected interface
- Lower `confidence_threshold` in config
- Check `logs/alerts.log`

### Replace auto-generated preprocessor

If you have the original training `preprocessor.pkl` and `feature_columns.pkl`, copy them to `models/` to match your trained model exactly.

## License

MIT — use responsibly and only on networks you own or are authorized to monitor.
"# An-Applied-Cyber-Security-Approach-to-Improving-Network-Security-in-Small-Businesses" 
"# An-Applied-Cyber-Security-Approach-to-Improving-Network-Security-in-Small-Businesses" 
