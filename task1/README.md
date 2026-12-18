# Task 1: Basic Network Sniffer

## Objective
Capture and inspect network packets locally, then display their source, destination,
transport protocol, ports, length, and payload text.

## Setup
```powershell
cd task1
py -m pip install -r requirements.txt
```

## Run
Open PowerShell as Administrator:

```powershell
py sniffer.py -c 20
py sniffer.py -i "Ethernet" -c 20 -f "tcp port 80"
py sniffer.py -c 10 --json
```

The optional BPF filter is passed directly to Scapy. Use only on networks and systems
you own or are authorized to monitor.
