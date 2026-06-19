# Network Packet Analyzer

> A dependency-free PCAP parser that decodes Ethernet/IP/TCP/UDP and reports traffic stats.

[![CI](https://github.com/anuradha-embedded/network-packet-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/anuradha-embedded/network-packet-analyzer/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Language: C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](https://en.cppreference.com/w/cpp/17)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS-lightgrey.svg)](#building)

## Overview

`pktanalyzer` reads classic libpcap (`.pcap`) capture files and produces a
traffic report — protocol mix, top talkers, busiest ports, byte totals, and
capture duration — without linking against `libpcap` or any other third-party
library. The file format is parsed straight from the bytes: the global header,
each per-packet record header, and the link-layer payload down through the
transport layer.

### Motivation

Capture tooling usually drags in `libpcap`, which complicates static builds,
cross-compilation, and constrained CI images. For triage and scripting you
frequently only need to *read* an existing `.pcap` and summarize it. This
project does exactly that with nothing but the C++17 standard library, so it
drops cleanly into any toolchain and builds offline. It also serves as a
compact, readable reference for how the on-disk pcap format and the common
network headers actually fit together.

## Features

- Parses the **classic libpcap** file format directly, handling **both
  magic-number byte orders** (`0xa1b2c3d4` / `0xd4c3b2a1`) and the
  microsecond and nanosecond timestamp variants.
- Decodes **Ethernet II → IPv4 / IPv6 → TCP / UDP / ICMP**, including 802.1Q
  VLAN tags and a bounded walk of IPv6 extension headers.
- Extracts source/destination MAC and IP, ports, protocol, on-wire length, and
  decoded **TCP control flags**.
- Aggregated report: total packets and bytes, **protocol distribution** with
  percentages, **top source and destination addresses** by packets and bytes,
  **top destination ports**, and **capture duration**.
- **Verbose mode** (`-v`) prints a one-line, tcpdump-style summary per packet.
- Output as human-readable **text** or machine-readable **JSON**.
- Protocol **filtering** (`--filter tcp|udp|icmp`) and a configurable ranking
  depth (`--top N`).
- Robust against truncated records and unsupported link types: it degrades
  gracefully instead of crashing, and reports how many records it could not
  fully decode.

## Design / Architecture

The code is split into a small core library (`npa_core`) and a thin CLI. Each
layer has a single responsibility and is independently testable.

```
                    +------------------+
   sample.pcap ---> |   PcapReader     |  global header + record headers,
                    |  (pcap_reader)   |  endianness handling, layer decode
                    +--------+---------+
                             | std::vector<Packet>
                             v
                    +------------------+      +------------------+
                    |    Analyzer      | ---> |     Report       |
                    |   (analyzer)     |      | counts, talkers, |
                    +--------+---------+      | ports, duration  |
                             |                +------------------+
                             v
                    +------------------+
                    |    Reporter      |  text / JSON / per-packet lines
                    |   (reporter)     |
                    +------------------+
```

| Component       | Responsibility                                                        |
|-----------------|-----------------------------------------------------------------------|
| `ByteReader`    | Bounds-checked, endianness-explicit cursor over a byte buffer.        |
| `Packet`        | One fully decoded record: metadata + L2/L3/L4 fields.                  |
| `PcapReader`    | Parses the file and decodes each record's headers.                    |
| `Analyzer`      | Pure aggregation of decoded packets into a `Report`.                  |
| `Reporter`      | Renders a `Report` as text or JSON, and per-packet verbose lines.     |
| `pktanalyzer`   | Argument parsing and orchestration.                                   |

All multi-byte reads go through `ByteReader`, which takes explicit
`*_be` / `*_le` methods, so decoding never depends on host byte order — the
same binary produces identical results on big- and little-endian machines.

## Building

The project needs only a C++17 compiler. Two build paths are provided.

### CMake

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

This produces `build/pktanalyzer` and regenerates `examples/sample.pcap` from
the bundled generator as part of the build.

### Make

```sh
make           # builds build-make/pktanalyzer, the generator, and the tests
make test      # builds and runs the test suite against the sample capture
make run       # builds and runs the analyzer on examples/sample.pcap
```

## Usage

```
Usage: pktanalyzer [options] <capture.pcap>

Options:
  --top N            number of entries in each ranking (default 5)
  --filter PROTO     keep only tcp | udp | icmp packets
  --report FORMAT    output format: text (default) | json
  -v, --verbose      print a one-line summary for every packet
  -h, --help         show this help and exit
```

### Text report

```sh
$ pktanalyzer examples/sample.pcap
Network Packet Analyzer - Capture Report
========================================

Summary
-------
  Total packets    : 9
  Total bytes      : 512 (512 B)
  Capture duration : 1.000000 s

Protocol distribution
---------------------
  TCP              5     55.6%
  UDP              3     33.3%
  ICMP             1     11.1%
  Other            0      0.0%

Top source addresses
--------------------
  192.168.0.10                                   5 pkts          302 bytes
  93.184.216.34                                  2 pkts          108 bytes
  192.168.0.20                                   1 pkts           54 bytes
  8.8.8.8                                        1 pkts           48 bytes

Top destination ports
---------------------
  port 80             3 pkts          195 bytes
  port 49152          2 pkts          108 bytes
  port 53             2 pkts          107 bytes
```

### Per-packet (verbose) mode

```sh
$ pktanalyzer -v --filter tcp examples/sample.pcap
#0     1718000000.000000     54B  TCP   192.168.0.10:49152 -> 93.184.216.34:80 [SYN]
#1     1718000000.120000     54B  TCP   93.184.216.34:80 -> 192.168.0.10:49152 [SYN ACK]
#2     1718000000.130000     54B  TCP   192.168.0.10:49152 -> 93.184.216.34:80 [ACK]
#3     1718000000.140000     87B  TCP   192.168.0.10:49152 -> 93.184.216.34:80 [ACK PSH]
#4     1718000000.250000     54B  TCP   93.184.216.34:80 -> 192.168.0.10:49152 [ACK FIN]
```

### JSON report

```sh
$ pktanalyzer --report json --top 3 examples/sample.pcap
{
  "total_packets": 9,
  "total_bytes": 512,
  "undecoded_records": 0,
  "duration_seconds": 1.000000,
  "protocols": {
    "tcp": 5,
    "udp": 3,
    "icmp": 1,
    "other": 0
  },
  "top_sources": [
    {"key": "192.168.0.10", "packets": 5, "bytes": 302},
    {"key": "93.184.216.34", "packets": 2, "bytes": 108},
    {"key": "192.168.0.20", "packets": 1, "bytes": 54}
  ],
  "top_dests": [
    {"key": "93.184.216.34", "packets": 3, "bytes": 195},
    {"key": "192.168.0.10", "packets": 3, "bytes": 156},
    {"key": "8.8.8.8", "packets": 2, "bytes": 107}
  ],
  "top_ports": [
    {"key": "80", "packets": 3, "bytes": 195},
    {"key": "49152", "packets": 2, "bytes": 108},
    {"key": "53", "packets": 2, "bytes": 107}
  ]
}
```

## Project Structure

```
network-packet-analyzer/
├── include/
│   ├── analyzer.hpp        # Report type and aggregation API
│   ├── byte_reader.hpp     # bounds-checked endianness-aware cursor
│   ├── packet.hpp          # decoded-packet model and helpers
│   ├── pcap_reader.hpp     # pcap file/record parser
│   └── reporter.hpp        # text/JSON/verbose rendering
├── src/
│   ├── analyzer.cpp
│   ├── main.cpp            # CLI entry point and argument parsing
│   ├── packet.cpp
│   ├── pcap_reader.cpp
│   └── reporter.cpp
├── tools/
│   └── gen_sample.cpp      # writes examples/sample.pcap
├── tests/
│   └── run_tests.cpp       # cassert-based unit + fixture tests
├── examples/
│   └── sample.pcap         # small valid synthetic capture
├── .github/workflows/ci.yml
├── CMakeLists.txt
├── Makefile
├── LICENSE
└── README.md
```

## Testing

Tests use `<cassert>` only — no external framework — and are wired into `ctest`.
They cover the byte reader, MAC/flag formatting, the analyzer's counting and
ranking, protocol filtering, and a parse of both magic-number byte orders.

The decisive test parses the bundled `examples/sample.pcap`, whose synthetic
contents are known exactly (a five-packet TCP exchange, three UDP datagrams,
and one ICMP echo), and asserts the packet count and per-protocol totals
(9 packets: 5 TCP, 3 UDP, 1 ICMP). The fixture is produced by `tools/gen_sample`
and regenerated during the build, so the on-disk file and the test's
expectations cannot drift apart.

```sh
ctest --test-dir build --output-on-failure
# or
make test
```

The test target is compiled with assertions enabled even in Release builds, so
`ctest` exercises real checks rather than no-ops.

## Roadmap / Future Work

- Support the newer **pcapng** container format alongside classic pcap.
- Decode additional transport/application hints (DNS, ARP, TLS SNI).
- **Flow reconstruction**: group packets into bidirectional 5-tuple sessions
  and report per-flow byte/packet counts.
- Optional **BPF-style filter expressions** rather than a fixed protocol enum.
- Streaming mode for captures too large to hold in memory.

## License

Released under the MIT License. See [LICENSE](LICENSE) for details.
