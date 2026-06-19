// Self-contained test suite for the packet analyzer. Uses <cassert> only; no
// external framework. Two layers of tests run:
//   1. In-memory round trips that build a tiny capture and assert decode/
//      analysis behaviour without touching the filesystem.
//   2. A parse of the bundled examples/sample.pcap whose synthetic contents
//      are known exactly, asserting packet and per-protocol counts.

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "analyzer.hpp"
#include "byte_reader.hpp"
#include "packet.hpp"
#include "pcap_reader.hpp"

namespace {

// --- Builder mirroring the on-disk format, for in-memory fixtures. ----------
struct Buf {
    std::vector<std::uint8_t> b;
    void u8(std::uint8_t v) { b.push_back(v); }
    void u16le(std::uint16_t v) {
        b.push_back(v & 0xFF);
        b.push_back((v >> 8) & 0xFF);
    }
    void u16be(std::uint16_t v) {
        b.push_back((v >> 8) & 0xFF);
        b.push_back(v & 0xFF);
    }
    void u32le(std::uint32_t v) {
        b.push_back(v & 0xFF);
        b.push_back((v >> 8) & 0xFF);
        b.push_back((v >> 16) & 0xFF);
        b.push_back((v >> 24) & 0xFF);
    }
    void u32be(std::uint32_t v) {
        b.push_back((v >> 24) & 0xFF);
        b.push_back((v >> 16) & 0xFF);
        b.push_back((v >> 8) & 0xFF);
        b.push_back(v & 0xFF);
    }
    void raw(const std::vector<std::uint8_t>& o) {
        b.insert(b.end(), o.begin(), o.end());
    }
};

std::vector<std::uint8_t> eth_ipv4_tcp(std::uint32_t src, std::uint32_t dst,
                                       std::uint16_t sport, std::uint16_t dport,
                                       std::uint8_t flags) {
    Buf l4;
    l4.u16be(sport);
    l4.u16be(dport);
    l4.u32be(1);
    l4.u32be(0);
    l4.u8(0x50);
    l4.u8(flags);
    l4.u16be(0xFFFF);
    l4.u16be(0);
    l4.u16be(0);

    Buf ip;
    ip.u8(0x45);
    ip.u8(0);
    ip.u16be(static_cast<std::uint16_t>(20 + l4.b.size()));
    ip.u16be(0);
    ip.u16be(0x4000);
    ip.u8(64);
    ip.u8(6);  // TCP
    ip.u16be(0);
    ip.u32be(src);
    ip.u32be(dst);
    ip.raw(l4.b);

    Buf eth;
    for (int i = 0; i < 6; ++i) eth.u8(static_cast<std::uint8_t>(0x10 + i));
    for (int i = 0; i < 6; ++i) eth.u8(static_cast<std::uint8_t>(0x20 + i));
    eth.u16be(0x0800);
    eth.raw(ip.b);
    return eth.b;
}

// Builds a complete capture in `order_le`-selectable byte order with one TCP
// packet, used to prove both magic-number orderings parse identically.
std::vector<std::uint8_t> tiny_capture(bool little_endian) {
    Buf f;
    if (little_endian) {
        f.u32le(0xa1b2c3d4);
        f.u16le(2);
        f.u16le(4);
        f.u32le(0);
        f.u32le(0);
        f.u32le(65535);
        f.u32le(1);
    } else {
        f.u32be(0xa1b2c3d4);
        f.u16be(2);
        f.u16be(4);
        f.u32be(0);
        f.u32be(0);
        f.u32be(65535);
        f.u32be(1);
    }
    auto frame = eth_ipv4_tcp(0xC0A80001, 0xC0A80002, 1234, 80, 0x02);
    std::uint32_t len = static_cast<std::uint32_t>(frame.size());
    if (little_endian) {
        f.u32le(100);
        f.u32le(0);
        f.u32le(len);
        f.u32le(len);
    } else {
        f.u32be(100);
        f.u32be(0);
        f.u32be(len);
        f.u32be(len);
    }
    f.raw(frame);
    return f.b;
}

void test_byte_reader() {
    std::vector<std::uint8_t> d = {0x01, 0x02, 0x03, 0x04, 0x05};
    npa::ByteReader r(d);
    assert(r.u8() == 0x01);
    assert(r.u16_be() == 0x0203);
    assert(r.remaining() == 2);
    assert(r.u16_le() == 0x0504);
    assert(r.exhausted());

    bool threw = false;
    try {
        r.u8();
    } catch (const std::out_of_range&) {
        threw = true;
    }
    assert(threw);

    npa::ByteReader r2(d);
    assert(r2.u32_be() == 0x01020304u);
    npa::ByteReader r3(d);
    assert(r3.u32_le() == 0x04030201u);
}

void test_both_byte_orders() {
    for (bool le : {true, false}) {
        npa::PcapReader reader(tiny_capture(le));
        assert(reader.header().swapped == le);  // BE probe sees LE files swapped
        assert(reader.header().link_type == npa::LinkType::Ethernet);
        assert(reader.packets().size() == 1);
        const npa::Packet& p = reader.packets()[0];
        assert(p.protocol == npa::Protocol::TCP);
        assert(p.src_ip == "192.168.0.1");
        assert(p.dst_ip == "192.168.0.2");
        assert(p.src_port == 1234);
        assert(p.dst_port == 80);
        assert((p.tcp_flags & npa::kTcpSyn) != 0);
    }
}

void test_tcp_flags_string() {
    npa::Packet p;
    p.protocol = npa::Protocol::TCP;
    p.tcp_flags = npa::kTcpSyn | npa::kTcpAck;
    assert(p.tcp_flag_string() == "SYN ACK");

    p.tcp_flags = npa::kTcpFin;
    assert(p.tcp_flag_string() == "FIN");

    npa::Packet u;
    u.protocol = npa::Protocol::UDP;
    u.tcp_flags = npa::kTcpSyn;
    assert(u.tcp_flag_string().empty());
}

void test_mac_formatting() {
    std::array<std::uint8_t, 6> mac = {0x02, 0x00, 0xab, 0xcd, 0xef, 0x09};
    assert(npa::mac_to_string(mac) == "02:00:ab:cd:ef:09");
}

void test_analyzer_counts_and_ranking() {
    std::vector<npa::Packet> packets;
    auto mk = [](npa::Protocol proto, const std::string& s,
                 const std::string& d, std::uint16_t dport,
                 std::uint32_t len) {
        npa::Packet p;
        p.has_l3 = true;
        p.ip_version = 4;
        p.src_ip = s;
        p.dst_ip = d;
        p.protocol = proto;
        p.original_len = len;
        if (proto == npa::Protocol::TCP || proto == npa::Protocol::UDP) {
            p.has_l4 = true;
            p.dst_port = dport;
        } else if (proto == npa::Protocol::ICMP) {
            p.has_l4 = true;
        }
        return p;
    };

    packets.push_back(mk(npa::Protocol::TCP, "10.0.0.1", "10.0.0.9", 80, 100));
    packets.push_back(mk(npa::Protocol::TCP, "10.0.0.1", "10.0.0.9", 80, 200));
    packets.push_back(mk(npa::Protocol::UDP, "10.0.0.2", "10.0.0.9", 53, 50));
    packets.push_back(mk(npa::Protocol::ICMP, "10.0.0.3", "10.0.0.9", 0, 64));

    npa::Report rep = npa::analyze(packets, 5);
    assert(rep.total_packets == 4);
    assert(rep.total_bytes == 414);
    assert(rep.tcp_packets == 2);
    assert(rep.udp_packets == 1);
    assert(rep.icmp_packets == 1);
    assert(rep.other_packets == 0);

    // 10.0.0.1 is the busiest source (2 packets, 300 bytes).
    assert(!rep.top_sources.empty());
    assert(rep.top_sources[0].key == "10.0.0.1");
    assert(rep.top_sources[0].packets == 2);
    assert(rep.top_sources[0].bytes == 300);

    // Every packet targets 10.0.0.9.
    assert(rep.top_dests[0].key == "10.0.0.9");
    assert(rep.top_dests[0].packets == 4);

    // Port 80 leads (2 packets) over port 53 (1 packet); ICMP has no port.
    assert(rep.top_ports[0].key == "80");
    assert(rep.top_ports[0].packets == 2);

    // Percentages.
    assert(rep.percent(rep.tcp_packets) > 49.0 &&
           rep.percent(rep.tcp_packets) < 51.0);
}

void test_filter() {
    std::vector<npa::Packet> packets;
    npa::Packet a;
    a.protocol = npa::Protocol::TCP;
    npa::Packet b;
    b.protocol = npa::Protocol::UDP;
    npa::Packet c;
    c.protocol = npa::Protocol::TCP;
    packets = {a, b, c};

    auto tcp = npa::filter_by_protocol(packets, npa::Protocol::TCP);
    assert(tcp.size() == 2);
    auto udp = npa::filter_by_protocol(packets, npa::Protocol::UDP);
    assert(udp.size() == 1);
    auto icmp = npa::filter_by_protocol(packets, npa::Protocol::ICMP);
    assert(icmp.empty());
}

// The decisive test: parse the committed sample and assert against the known
// synthetic capture (5 TCP, 3 UDP, 1 ICMP = 9 packets).
void test_sample_pcap(const char* path) {
    npa::PcapReader reader(path);
    const auto& packets = reader.packets();
    assert(packets.size() == 9);

    npa::Report rep = npa::analyze(packets, 10);
    assert(rep.total_packets == 9);
    assert(rep.tcp_packets == 5);
    assert(rep.udp_packets == 3);
    assert(rep.icmp_packets == 1);
    assert(rep.other_packets == 0);

    // The capture spans roughly one second (ICMP record is at base + 1s).
    assert(rep.duration_seconds >= 1.0 && rep.duration_seconds < 1.1);

    // 192.168.0.10 (host1) is the dominant talker: it originates the SYN, the
    // ACK, the data push, two of three UDP exchanges' worth on its side, and
    // the ICMP echo. Assert it is the top source.
    assert(!rep.top_sources.empty());
    assert(rep.top_sources[0].key == "192.168.0.10");

    // Destination port 80 should appear among the top ports (3 TCP packets go
    // to it: SYN, ACK, PSH/ACK).
    bool saw_port_80 = false;
    for (const auto& e : rep.top_ports) {
        if (e.key == "80") {
            saw_port_80 = true;
            assert(e.packets == 3);
        }
    }
    assert(saw_port_80);

    // No records should have been left undecoded.
    assert(reader.skipped_records() == 0);
}

}  // namespace

int main(int argc, char** argv) {
    test_byte_reader();
    test_both_byte_orders();
    test_tcp_flags_string();
    test_mac_formatting();
    test_analyzer_counts_and_ranking();
    test_filter();

    if (argc >= 2) {
        test_sample_pcap(argv[1]);
    } else {
        std::fprintf(stderr,
                     "warning: no sample.pcap path given; skipping file test\n");
    }

    std::printf("All tests passed.\n");
    return 0;
}
