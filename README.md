# Scapy Packet Analyzer

[![Packet Analyzer CI](https://github.com/Hritik200399100/packet-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/Hritik200399100/packet-analyzer/actions/workflows/tests.yml)

A Python packet-capture and traffic-analysis tool for **authorized local labs**. Built with Scapy, it captures packets from a selected network interface, identifies common protocols, groups TCP/UDP conversations, and exports JSON, CSV, and PCAP files.

## Features

- Live packet capture from a selected interface.
- Optional BPF capture filters, such as `tcp`, `udp`, or `port 53`.
- Protocol identification: TCP, UDP, DNS, ICMP, ARP, IPv4, IPv6, Ethernet.
- Packet metadata: timestamp, source/destination, ports, and packet length.
- Basic bidirectional TCP/UDP session summaries.
- JSON and CSV analysis reports, plus a PCAP capture for Wireshark.
- Capture safeguards: duration 1–60 seconds and maximum 1,000 packets.

## Requirements

- Python 3.10+
- Scapy
- Linux is recommended for live capture; packet-capture permissions may require `sudo`.

## Setup on Kali Linux

```bash
git clone https://github.com/Hritik200399100/packet-analyzer.git
cd packet-analyzer
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

List available interfaces:

```bash
python3 packet_analyzer.py --list-interfaces
```

## Usage

Capture up to 200 packets for 15 seconds on `eth0`:

```bash
sudo .venv/bin/python packet_analyzer.py --interface eth0
```

Capture localhost traffic:

```bash
sudo .venv/bin/python packet_analyzer.py --interface lo --duration 10 --count 100
```

Apply a BPF filter:

```bash
sudo .venv/bin/python packet_analyzer.py --interface eth0 --filter "tcp port 80" --duration 20
```

Capture DNS traffic:

```bash
sudo .venv/bin/python packet_analyzer.py --interface eth0 --filter "port 53" --duration 15
```

Reports are written to `reports/` by default:
- `.json` — packet rows, protocol counts, and session summaries
- `.csv` — one row per packet
- `.pcap` — captured packets for inspection in Wireshark

## Run tests

```bash
python3 -m unittest discover -s tests -v
```

Tests construct synthetic packets locally and do not sniff network traffic.

## How it works

1. Scapy captures packets from the selected interface.
2. Each packet is classified by protocol layers.
3. Packet metadata is extracted into structured rows.
4. TCP/UDP packets are grouped into bidirectional endpoint pairs.
5. JSON, CSV, and PCAP outputs are written to the report directory.

## Limitations and responsible use

- Capture only traffic on systems/networks you own or have explicit permission to monitor.
- Packet contents can contain sensitive information. Keep captures private and do not publish PCAP files containing other people's traffic.
- This is a learning analyzer, not a full protocol dissector or intrusion-detection system.
- Session grouping is a basic endpoint-pair summary, not full TCP stream reassembly.
- BPF filter syntax depends on libpcap support on the host.
- Capturing on Wi-Fi does not automatically provide monitor-mode or raw 802.11 frames.

## Learning outcomes

Packet capture, Ethernet/IP/TCP/UDP layers, DNS, BPF filters, packet metadata, basic session analysis, Scapy, PCAP, and structured reporting.

## License

MIT. See [LICENSE](LICENSE).

## Lab evidence

The following screenshots were captured during the Kali Linux lab exercises in this repository.

### ICMP capture

![Wireshark ICMP localhost capture](docs/screenshots/icmp-capture.png)

### TCP handshake and HTTP traffic

![Wireshark TCP port 8080 capture](docs/screenshots/tcp-analysis.png)

### DNS queries and responses

![Wireshark DNS capture](docs/screenshots/dns-analysis.png)

The lab demonstrated 20 ICMP packets on loopback, 24 TCP packets for a local HTTP service on port 8080, and 12 DNS packets on the VM network interface. Counts are specific to those recorded runs and will vary in future captures.
