// Generates the bundled examples/sample.pcap fixture. The capture is a small
// but valid classic libpcap file containing a handful of synthetic Ethernet II
// frames carrying IPv4 TCP, UDP, and ICMP traffic. The byte layout is written
// explicitly so the resulting file is deterministic and independent of host
// endianness, and so the analyzer's test suite can assert exact counts.
//
// Usage: gen_sample <output.pcap>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

// We emit a little-endian file (magic 0xa1b2c3d4 stored LE), the layout most
// commonly produced by tcpdump on x86 hosts. The analyzer must handle this
// regardless of the machine it runs on.
class Builder {
public:
    void u8(std::uint8_t v) { buf_.push_back(v); }

    void u16le(std::uint16_t v) {
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
    }

    void u16be(std::uint16_t v) {
        buf_.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFF));
    }

    void u32le(std::uint32_t v) {
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
    }

    void u32be(std::uint32_t v) {
        buf_.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
        buf_.push_back(static_cast<std::uint8_t>(v & 0xFF));
    }

    void bytes(const std::uint8_t* p, std::size_t n) {
        buf_.insert(buf_.end(), p, p + n);
    }

    std::size_t size() const { return buf_.size(); }
    const std::vector<std::uint8_t>& data() const { return buf_; }

private:
    std::vector<std::uint8_t> buf_;
};

constexpr std::uint8_t kIpProtoICMP = 1;
constexpr std::uint8_t kIpProtoTCP = 6;
constexpr std::uint8_t kIpProtoUDP = 17;

// Builds an Ethernet II + IPv4 + (TCP|UDP|ICMP) frame into `out`. `payload`
// is the L4 body appended after the transport header. Returns nothing; the
// frame is appended to `out`.
std::vector<std::uint8_t> make_frame(const std::uint8_t src_mac[6],
                                     const std::uint8_t dst_mac[6],
                                     std::uint32_t src_ip, std::uint32_t dst_ip,
                                     std::uint8_t proto, std::uint16_t src_port,
                                     std::uint16_t dst_port,
                                     std::uint8_t tcp_flags,
                                     const std::vector<std::uint8_t>& payload) {
    Builder l4;
    if (proto == kIpProtoTCP) {
        l4.u16be(src_port);
        l4.u16be(dst_port);
        l4.u32be(0x00000001);  // sequence number
        l4.u32be(0x00000000);  // acknowledgment number
        l4.u8(0x50);           // data offset = 5 (20 bytes), reserved = 0
        l4.u8(tcp_flags);
        l4.u16be(0xFFFF);      // window
        l4.u16be(0x0000);      // checksum (not validated by the analyzer)
        l4.u16be(0x0000);      // urgent pointer
    } else if (proto == kIpProtoUDP) {
        l4.u16be(src_port);
        l4.u16be(dst_port);
        l4.u16be(static_cast<std::uint16_t>(8 + payload.size()));  // length
        l4.u16be(0x0000);                                          // checksum
    } else if (proto == kIpProtoICMP) {
        l4.u8(8);          // type: echo request
        l4.u8(0);          // code
        l4.u16be(0x0000);  // checksum
        l4.u16be(0x1234);  // identifier
        l4.u16be(0x0001);  // sequence
    }
    if (!payload.empty()) {
        l4.bytes(payload.data(), payload.size());
    }

    const std::uint16_t ip_total_len =
        static_cast<std::uint16_t>(20 + l4.size());

    Builder ip;
    ip.u8(0x45);  // version 4, IHL 5
    ip.u8(0x00);  // DSCP/ECN
    ip.u16be(ip_total_len);
    ip.u16be(0x0000);  // identification
    ip.u16be(0x4000);  // flags: don't fragment
    ip.u8(64);         // TTL
    ip.u8(proto);
    ip.u16be(0x0000);  // header checksum (analyzer does not verify)
    ip.u32be(src_ip);
    ip.u32be(dst_ip);
    ip.bytes(l4.data().data(), l4.size());

    Builder eth;
    eth.bytes(dst_mac, 6);
    eth.bytes(src_mac, 6);
    eth.u16be(0x0800);  // EtherType IPv4
    eth.bytes(ip.data().data(), ip.size());

    return eth.data();
}

std::uint32_t ipv4(std::uint8_t a, std::uint8_t b, std::uint8_t c,
                   std::uint8_t d) {
    return (static_cast<std::uint32_t>(a) << 24) |
           (static_cast<std::uint32_t>(b) << 16) |
           (static_cast<std::uint32_t>(c) << 8) | d;
}

std::vector<std::uint8_t> ascii(const char* s) {
    std::vector<std::uint8_t> v;
    for (const char* p = s; *p; ++p) v.push_back(static_cast<std::uint8_t>(*p));
    return v;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <output.pcap>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const std::uint8_t mac_a[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const std::uint8_t mac_b[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    const std::uint8_t mac_c[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03};

    const std::uint32_t host1 = ipv4(192, 168, 0, 10);
    const std::uint32_t host2 = ipv4(192, 168, 0, 20);
    const std::uint32_t dns = ipv4(8, 8, 8, 8);
    const std::uint32_t web = ipv4(93, 184, 216, 34);

    // TCP flag bits.
    const std::uint8_t SYN = 0x02;
    const std::uint8_t ACK = 0x10;
    const std::uint8_t PSH = 0x08;
    const std::uint8_t FIN = 0x01;

    struct Record {
        std::uint32_t ts_sec;
        std::uint32_t ts_usec;
        std::vector<std::uint8_t> frame;
    };

    std::vector<Record> records;
    std::uint32_t base = 1718000000;  // arbitrary fixed epoch for determinism

    // A TCP handshake + data + teardown towards a web server (host1 -> web).
    records.push_back({base, 0,
                       make_frame(mac_a, mac_c, host1, web, kIpProtoTCP, 49152,
                                  80, SYN, {})});
    records.push_back({base, 120000,
                       make_frame(mac_c, mac_a, web, host1, kIpProtoTCP, 80,
                                  49152, static_cast<std::uint8_t>(SYN | ACK),
                                  {})});
    records.push_back({base, 130000,
                       make_frame(mac_a, mac_c, host1, web, kIpProtoTCP, 49152,
                                  80, ACK, {})});
    records.push_back(
        {base, 140000,
         make_frame(mac_a, mac_c, host1, web, kIpProtoTCP, 49152, 80,
                    static_cast<std::uint8_t>(PSH | ACK),
                    ascii("GET / HTTP/1.1\r\nHost: example\r\n\r\n"))});
    records.push_back({base, 250000,
                       make_frame(mac_c, mac_a, web, host1, kIpProtoTCP, 80,
                                  49152, static_cast<std::uint8_t>(FIN | ACK),
                                  {})});

    // Two DNS-style UDP queries (host1 -> dns, host2 -> dns).
    records.push_back({base, 300000,
                       make_frame(mac_a, mac_c, host1, dns, kIpProtoUDP, 51000,
                                  53, 0, ascii("example.com"))});
    records.push_back({base, 305000,
                       make_frame(mac_b, mac_c, host2, dns, kIpProtoUDP, 51001,
                                  53, 0, ascii("anuradha.dev"))});

    // One UDP response (dns -> host1).
    records.push_back({base, 320000,
                       make_frame(mac_c, mac_a, dns, host1, kIpProtoUDP, 53,
                                  51000, 0, ascii("answer"))});

    // One ICMP echo request (host1 -> host2).
    records.push_back({base + 1, 0,
                       make_frame(mac_a, mac_b, host1, host2, kIpProtoICMP, 0,
                                  0, 0, ascii("ping-payload"))});

    Builder file;
    file.u32le(0xa1b2c3d4);  // magic (microsecond, little-endian on disk)
    file.u16le(2);           // version major
    file.u16le(4);           // version minor
    file.u32le(0);           // thiszone (GMT offset)
    file.u32le(0);           // sigfigs
    file.u32le(65535);       // snaplen
    file.u32le(1);           // link type: LINKTYPE_ETHERNET

    for (const Record& r : records) {
        const std::uint32_t len = static_cast<std::uint32_t>(r.frame.size());
        file.u32le(r.ts_sec);
        file.u32le(r.ts_usec);
        file.u32le(len);  // included length
        file.u32le(len);  // original length
        file.bytes(r.frame.data(), r.frame.size());
    }

    std::ofstream out(argv[1], std::ios::binary | std::ios::trunc);
    if (!out) {
        std::fprintf(stderr, "error: cannot open output file '%s'\n", argv[1]);
        return EXIT_FAILURE;
    }
    out.write(reinterpret_cast<const char*>(file.data().data()),
              static_cast<std::streamsize>(file.size()));
    if (!out) {
        std::fprintf(stderr, "error: failed writing '%s'\n", argv[1]);
        return EXIT_FAILURE;
    }

    std::printf("wrote %zu packets, %zu bytes to %s\n", records.size(),
                file.size(), argv[1]);
    return EXIT_SUCCESS;
}
