# Scapy Packet Analyzer

A Python packet-capture and traffic-analysis tool for **authorized local labs**. Built with Scapy, it captures packets from a selected network interface, identifies common protocols, groups TCP/UDP conversations, and exports JSON, CSV, and PCAP files.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Scapy](https://img.shields.io/badge/Scapy-2.x-green)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-informational)
![License](https://img.shields.io/badge/License-MIT-green)

## Demonstrated capabilities

This project was exercised in a Kali Linux virtual machine using localhost and the VM's own resolver traffic:
- **ICMP:** captured 20 packets on the loopback interface.
- **TCP/HTTP:** captured 24 TCP packets for a local HTTP server on port 8080; Wireshark showed the TCP connection setup and HTTP request/response.
- **DNS:** captured 12 DNS packets on `eth0`, including queries and responses for A and AAAA records.

These are observed lab results, not benchmark claims. Example packet counts vary between runs.

## Features

- Live packet capture from a selected network interface.
- Optional BPF capture filters, such as `tcp port 80`, `udp port 53`, or `icmp`.
- Protocol identification: TCP, UDP, DNS, ICMP, ARP, IPv4, and IPv6.
- Packet metadata: timestamp, source/destination, ports, and packet length.
- Basic bidirectional TCP/UDP session summaries.
- JSON and CSV analysis reports, plus a PCAP capture for Wireshark.
- Capture limits: duration 1–60 seconds and maximum 1,000 packets.

## Project structure

```text
packet-analyzer/
├── packet_analyzer.py
├── tests/
│   └── test_packet_analyzer.py
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

## Requirements

- Python 3.10+
- Scapy 2.x
- Linux is recommended for live capture.
- Packet-capture permissions may require `sudo`.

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

Capture local HTTP traffic on port 8080:

```bash
sudo .venv/bin/python packet_analyzer.py --interface lo --filter "tcp port 8080" --duration 30
```

Capture DNS traffic on the VM's network interface:

```bash
sudo .venv/bin/python packet_analyzer.py --interface eth0 --filter "udp port 53" --duration 30
```

Reports are written to `reports/` by default:
- `.json` — packet rows, protocol counts, and session summaries
- `.csv` — one row per packet
- `.pcap` — captured packets for inspection in Wireshark

## Run automated tests

```bash
python3 -m unittest discover -s tests -v
```

The six tests construct synthetic packets locally and check protocol classification, port extraction, summary counts, and bidirectional session grouping. The user ran this suite in Kali Linux and observed all six tests passing.

## How it works

1. Scapy captures packets from the selected interface.
2. Each packet is classified by protocol layers.
3. Packet metadata is extracted into structured rows.
4. TCP/UDP packets are grouped into bidirectional endpoint pairs.
5. JSON, CSV, and PCAP outputs are written to the report directory.

## Limitations

- This is a learning analyzer, not a full protocol dissector or intrusion-detection system.
- Session grouping is a basic endpoint-pair summary, not full TCP stream reassembly.
- Service/application interpretation is delegated to tools such as Wireshark; this script records packet-level metadata.
- BPF filter syntax depends on libpcap support on the host.
- Capturing on Wi-Fi does not automatically provide monitor-mode or raw 802.11 frames.

## Responsible use and privacy

**Capture only traffic on systems/networks you own or have explicit permission to monitor.** Packet captures can contain sensitive information. Keep PCAP and report files private and do not publish captures containing other people's traffic. The repository ignores generated reports and PCAP files by default.

## Learning outcomes

Packet capture, Ethernet/IP/TCP/UDP layers, DNS, BPF filters, packet metadata, basic session analysis, Scapy, PCAP, Wireshark, and structured reporting.

## License

MIT. See [LICENSE](LICENSE).
