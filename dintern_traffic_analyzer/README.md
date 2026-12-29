# Network Traffic Analyzer

A beginner-friendly defensive cybersecurity project using Python, Scapy and Streamlit. It analyzes offline PCAP/PCAPNG files and summarizes protocols, packet counts, source/destination IPs and high-volume sources.

## Features
- Offline PCAP/PCAPNG reading with Scapy
- Protocol and packet-count summaries
- Source and destination IP counts
- Frequent source-to-destination pairs
- Configurable unusual-volume threshold
- CSV and JSON report export
- Synthetic PCAP generator and unit tests

## Safety and scope
Offline analysis only: the app does not sniff live traffic, scan hosts or transmit packets. Use synthetic captures or files you are authorized to analyze. Uploaded data is processed in memory and is not intentionally saved by the app.

## Threshold rule
Default: 100 packets per source IP in the uploaded capture. A source is flagged only when its count is **greater than** the threshold. This is a simple educational heuristic, not proof of malicious activity; busy legitimate hosts may also exceed it. Capture duration and network context matter.

## Requirements
Python 3.10+ and pip.

## Setup on Windows
```powershell
git clone https://github.com/YOUR-USERNAME/dintern_traffic_analyzer.git
cd dintern_traffic_analyzer
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Generate a synthetic PCAP
```bash
python generate_sample_pcap.py
```
This creates `samples/synthetic_lab.pcap` using documentation-only IP ranges and does not capture or send real traffic. With threshold 100, synthetic source `192.0.2.99` should be flagged.

## Run the app
```bash
streamlit run app.py
```
Open the local URL shown by Streamlit (normally http://localhost:8501), upload `samples/synthetic_lab.pcap`, and select **Analyze capture**.

## Run tests
```bash
python -m unittest discover -s tests -v
```

## Files
- `app.py`: Streamlit interface
- `traffic_analyzer.py`: PCAP parsing, analysis and report generation
- `generate_sample_pcap.py`: synthetic capture generator
- `tests/test_traffic_analyzer.py`: automated tests
- `requirements.txt`: dependencies
- `.gitignore`: excludes temporary files and environments

## Limitations
Basic protocol/IP summary, not deep packet inspection. Non-IP frames are counted but do not appear in IP endpoint tables. Threshold alerts need human interpretation. Encrypted payloads are not decrypted.

For education and authorized defensive monitoring only.
