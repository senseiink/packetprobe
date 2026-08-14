# PacketProbe

A real-time network traffic analyzer built in Python with **Scapy**. It captures live traffic on a network interface, breaks sessions down by protocol and endpoint, and exports the results as CSV, JSON, and PCAP for further analysis in Wireshark.

PacketProbe is an original project written for hands-on learning in network traffic analysis and offensive security tooling.

## Features

- Live packet capture on any interface
- TCP, UDP, and ICMP detection
- Filter by protocol, source/destination IP, and source/destination port
- Real-time counters: protocol share, top hosts, endpoints, ports, TCP flags
- Verbose per-packet output mode
- CSV, JSON, and PCAP export on exit
- Graceful Ctrl+C shutdown with a session summary
- `--demo` mode that runs a synthetic capture entirely offline
- Optional ANSI-colored output

## Requirements

- Python 3.8+
- Scapy (`pip install scapy`)
- On Windows, [Npcap](https://npcap.com/) for live capture

## Installation

```bash
git clone https://github.com/senseiink/packetprobe.git
cd packetprobe
pip install -r requirements.txt
```

## Usage

Capture on an interface:

```bash
sudo python3 packetprobe.py -i eth0
```

Capture only TCP traffic from a specific host, 200 packets max:

```bash
sudo python3 packetprobe.py -i wlan0 --tcp --src 192.168.1.10 -c 200
```

Filter by destination port:

```bash
sudo python3 packetprobe.py -i eth0 --dport 443
```

Print every matching packet as it is seen:

```bash
sudo python3 packetprobe.py -i eth0 -v
```

Run an offline synthetic capture (no interface needed):

```bash
python3 packetprobe.py --demo
```

Stop a live capture with `Ctrl+C` to print the summary and export files.

## Output

By default files are written with the prefix `capture` (change with `-o`):

- `capture.csv` — per-packet rows
- `capture.json` — session metadata plus every packet
- `capture.pcap` — raw traffic for Wireshark

## Session summary example

```
====================================================
   PacketProbe — Session Summary
====================================================
  Captured packets     : 500
  Bytes inspected      : 42,800
  Duration             : 12.3s

  Protocol breakdown
  TCP    452  90.4%  ##########################################
  UDP     40   8.0%  ####
  ICMP     8   1.6%  #

  Top source hosts
  192.168.1.24                       128
  ...

====================================================
```

## Project structure

```
packetprobe/
├── packetprobe.py      # single-file analyzer
├── requirements.txt
├── README.md
└── LICENSE
```

## License

[MIT](LICENSE)
