# network_toolkit.exe

A collection of network tools for scanning, monitoring, and analyzing network traffic.


## Quick Start

Install requirements:

```bash
pip install scapy
```

Run help:

```bash
python3 network_toolkit.py --help
```

## Usage

Discover hosts in a network:

```bash
sudo python3 network_toolkit.py discover 192.168.1.0/24
```

Scan port range:

```bash
python3 network_toolkit.py portscan 192.168.1.10 1 1024
```

Sniff packets with an optional filter:

```bash
sudo python3 network_toolkit.py sniff --iface eth0 --filter "tcp"
```

Log packet summaries to a file:

```bash
sudo python3 network_toolkit.py sniff --iface eth0 --output packet_logs.txt
```

## Project Files

- `network_toolkit.py` unified CLI entrypoint
- `network_scanner.py` original standalone host scanner
- `port_scanner.py` original standalone port scanner
- `sniffer2.py` original standalone sniffer
- `arp_spoofing.py` and `dns_spoofing.py` kept as separate experimental scripts

## Notes

- Raw packet operations typically require root privileges (`sudo`).
- Use only in authorized environments.

## Educational Purposes Only

The author of these scripts assumes no liability for any misuse or damage resulting from the use of this code. By using these scripts, you acknowledge and agree that you are solely responsible for any consequences of their use.
