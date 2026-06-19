#include "pcap_reader.hpp"

#include <cstdio>
#include <fstream>
#include <stdexcept>

#include "byte_reader.hpp"

namespace npa {

// Classic libpcap magic numbers. The "swapped" variants indicate the file was
// written on a machine of the opposite endianness; the nanosecond variants
// indicate the timestamp fractional part is in nanoseconds rather than micros.
namespace {
constexpr std::uint32_t kMagicMicroBE = 0xa1b2c3d4;  // same-order, microsecond
constexpr std::uint32_t kMagicMicroSwapped = 0xd4c3b2a1;
constexpr std::uint32_t kMagicNanoBE = 0xa1b23c4d;   // same-order, nanosecond
constexpr std::uint32_t kMagicNanoSwapped = 0x4d3cb2a1;

std::string ipv4_to_string(std::uint32_t addr_be) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (addr_be >> 24) & 0xFF, (addr_be >> 16) & 0xFF,
                  (addr_be >> 8) & 0xFF, addr_be & 0xFF);
    return std::string(buf);
}

// Formats an IPv6 address with the standard "::" zero-run compression.
std::string ipv6_to_string(const std::uint8_t* a) {
    std::uint16_t groups[8];
    for (int i = 0; i < 8; ++i) {
        groups[i] = static_cast<std::uint16_t>((a[i * 2] << 8) | a[i * 2 + 1]);
    }
    // Find the longest run of zero groups (length >= 2) to compress.
    int best_start = -1, best_len = 0;
    int cur_start = -1, cur_len = 0;
    for (int i = 0; i < 8; ++i) {
        if (groups[i] == 0) {
            if (cur_start < 0) cur_start = i;
            ++cur_len;
            if (cur_len > best_len) {
                best_len = cur_len;
                best_start = cur_start;
            }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) best_start = -1;

    std::string out;
    char seg[8];
    for (int i = 0; i < 8;) {
        if (i == best_start) {
            out += (i == 0) ? "::" : ":";
            i += best_len;
            continue;
        }
        std::snprintf(seg, sizeof(seg), "%x", groups[i]);
        out += seg;
        if (i != 7 && (i + 1) != best_start) out += ":";
        else if ((i + 1) == best_start && (best_start + best_len) < 8) { /* colon added by run */ }
        ++i;
    }
    if (out.empty()) out = "::";
    return out;
}
}  // namespace

std::vector<std::uint8_t> read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        throw std::runtime_error("cannot open file: " + path);
    }
    std::streamsize size = in.tellg();
    if (size < 0) {
        throw std::runtime_error("cannot determine size of file: " + path);
    }
    in.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(size));
    if (size > 0 && !in.read(reinterpret_cast<char*>(buf.data()), size)) {
        throw std::runtime_error("error reading file: " + path);
    }
    return buf;
}

PcapReader::PcapReader(const std::string& path)
    : buffer_(read_file(path)) {
    parse();
}

PcapReader::PcapReader(std::vector<std::uint8_t> buffer)
    : buffer_(std::move(buffer)) {
    parse();
}

void PcapReader::parse_global_header() {
    if (buffer_.size() < 24) {
        throw std::runtime_error("file too small to contain a pcap header");
    }
    // The magic number is read big-endian first so we can compare against the
    // canonical constants regardless of host order, then decide swapping.
    ByteReader probe(buffer_.data(), buffer_.size());
    std::uint32_t magic = probe.u32_be();
    header_.magic = magic;

    if (magic == kMagicMicroBE) {
        header_.swapped = false;
        header_.nanosecond = false;
    } else if (magic == kMagicMicroSwapped) {
        header_.swapped = true;
        header_.nanosecond = false;
    } else if (magic == kMagicNanoBE) {
        header_.swapped = false;
        header_.nanosecond = true;
    } else if (magic == kMagicNanoSwapped) {
        header_.swapped = true;
        header_.nanosecond = true;
    } else {
        throw std::runtime_error("not a libpcap file: bad magic number");
    }

    // Remaining header fields use the file's native order. "swapped" here means
    // the file order differs from the big-endian reading above: if the file is
    // little-endian (the common case on x86) we read little-endian fields.
    ByteReader r(buffer_.data(), buffer_.size());
    r.skip(4);  // already consumed the magic
    const bool le = header_.swapped;  // file is little-endian relative to BE probe
    auto u16 = [&]() { return le ? r.u16_le() : r.u16_be(); };
    auto u32 = [&]() { return le ? r.u32_le() : r.u32_be(); };

    header_.version_major = u16();
    header_.version_minor = u16();
    header_.thiszone = static_cast<std::int32_t>(u32());
    header_.sigfigs = u32();
    header_.snaplen = u32();
    std::uint32_t lt = u32();
    switch (lt) {
        case 1:
            header_.link_type = LinkType::Ethernet;
            break;
        case 101:
            header_.link_type = LinkType::Raw;
            break;
        case 0:
            header_.link_type = LinkType::Null;
            break;
        default:
            header_.link_type = LinkType::Unknown;
            break;
    }
}

void PcapReader::parse() {
    parse_global_header();

    const bool le = header_.swapped;
    ByteReader r(buffer_.data(), buffer_.size());
    r.seek(24);  // skip the 24-byte global header

    auto u32 = [&]() { return le ? r.u32_le() : r.u32_be(); };

    std::uint64_t index = 0;
    while (r.remaining() >= 16) {
        Packet pkt;
        pkt.index = index;
        pkt.ts_sec = u32();
        pkt.ts_usec = u32();
        std::uint32_t incl_len = u32();
        std::uint32_t orig_len = u32();
        pkt.captured_len = incl_len;
        pkt.original_len = orig_len;

        if (incl_len > r.remaining()) {
            // Truncated final record: stop cleanly rather than throwing.
            ++skipped_;
            break;
        }

        const std::uint8_t* payload = r.bytes(incl_len);
        try {
            decode_link_layer(pkt, payload, incl_len);
        } catch (const std::out_of_range&) {
            // Layer payload shorter than its own header claims. Keep the
            // record (we still know its length/timestamp) but mark it skipped
            // for decode-depth accounting.
            ++skipped_;
        }
        packets_.push_back(std::move(pkt));
        ++index;
    }
}

void PcapReader::decode_link_layer(Packet& pkt, const std::uint8_t* data,
                                   std::size_t len) {
    switch (header_.link_type) {
        case LinkType::Ethernet:
            decode_ethernet(pkt, data, len);
            break;
        case LinkType::Raw: {
            // Raw IP: first nibble tells us the version.
            if (len == 0) return;
            std::uint8_t version = data[0] >> 4;
            if (version == 4) {
                decode_ipv4(pkt, data, len);
            } else if (version == 6) {
                decode_ipv6(pkt, data, len);
            }
            break;
        }
        case LinkType::Null: {
            // BSD loopback: 4-byte host-order address family, then IP.
            if (len < 4) return;
            ByteReader r(data, len);
            std::uint32_t af = r.u32_le();
            const std::uint8_t* ip = data + 4;
            std::size_t ip_len = len - 4;
            if (af == 2) {
                decode_ipv4(pkt, ip, ip_len);
            } else if (af == 24 || af == 28 || af == 30) {
                decode_ipv6(pkt, ip, ip_len);
            }
            break;
        }
        default:
            break;  // unsupported link type: leave packet at metadata only
    }
}

void PcapReader::decode_ethernet(Packet& pkt, const std::uint8_t* data,
                                 std::size_t len) {
    ByteReader r(data, len);
    for (int i = 0; i < 6; ++i) pkt.dst_mac[i] = r.u8();
    for (int i = 0; i < 6; ++i) pkt.src_mac[i] = r.u8();
    std::uint16_t ethertype = r.u16_be();

    // Skip 802.1Q VLAN tags so the inner EtherType is what we record.
    while (ethertype == 0x8100 || ethertype == 0x88A8) {
        r.skip(2);  // VLAN TCI
        ethertype = r.u16_be();
    }
    pkt.ethertype = ethertype;

    const std::uint8_t* l3 = data + r.position();
    std::size_t l3_len = len - r.position();
    if (ethertype == kEtherTypeIPv4) {
        decode_ipv4(pkt, l3, l3_len);
    } else if (ethertype == kEtherTypeIPv6) {
        decode_ipv6(pkt, l3, l3_len);
    }
}

void PcapReader::decode_ipv4(Packet& pkt, const std::uint8_t* data,
                             std::size_t len) {
    ByteReader r(data, len);
    std::uint8_t vihl = r.u8();
    std::uint8_t version = vihl >> 4;
    if (version != 4) return;
    std::size_t ihl = static_cast<std::size_t>(vihl & 0x0F) * 4;
    if (ihl < 20) return;  // malformed header length

    r.skip(1);             // DSCP/ECN
    r.skip(2);             // total length
    r.skip(2);             // identification
    r.skip(2);             // flags + fragment offset
    r.skip(1);             // TTL
    std::uint8_t proto = r.u8();
    r.skip(2);             // header checksum
    std::uint32_t src = r.u32_be();
    std::uint32_t dst = r.u32_be();

    pkt.has_l3 = true;
    pkt.ip_version = 4;
    pkt.src_ip = ipv4_to_string(src);
    pkt.dst_ip = ipv4_to_string(dst);

    if (ihl > len) return;
    const std::uint8_t* l4 = data + ihl;
    std::size_t l4_len = len - ihl;
    decode_transport(pkt, proto, l4, l4_len);
}

void PcapReader::decode_ipv6(Packet& pkt, const std::uint8_t* data,
                             std::size_t len) {
    ByteReader r(data, len);
    std::uint32_t vtcfl = r.u32_be();
    std::uint8_t version = static_cast<std::uint8_t>(vtcfl >> 28);
    if (version != 6) return;
    r.skip(2);  // payload length
    std::uint8_t next_header = r.u8();
    r.skip(1);  // hop limit
    const std::uint8_t* src = r.bytes(16);
    const std::uint8_t* dst = r.bytes(16);

    pkt.has_l3 = true;
    pkt.ip_version = 6;
    pkt.src_ip = ipv6_to_string(src);
    pkt.dst_ip = ipv6_to_string(dst);

    // Walk a bounded set of extension headers to find the transport layer.
    std::size_t offset = 40;
    std::uint8_t nh = next_header;
    int guard = 0;
    while (guard++ < 8) {
        bool is_ext =
            (nh == 0 || nh == 43 || nh == 44 || nh == 60 || nh == 51);
        if (!is_ext) break;
        if (offset + 2 > len) return;
        std::uint8_t this_nh = data[offset];
        std::uint8_t hdr_ext_len = data[offset + 1];
        std::size_t advance = (nh == 51)
                                  ? (static_cast<std::size_t>(hdr_ext_len) + 2) * 4
                                  : (static_cast<std::size_t>(hdr_ext_len) + 1) * 8;
        offset += advance;
        nh = this_nh;
    }

    if (offset > len) return;
    const std::uint8_t* l4 = data + offset;
    std::size_t l4_len = len - offset;

    // Map ICMPv6 onto the ICMP bucket for reporting purposes.
    std::uint8_t mapped = (nh == kIpProtoICMPv6) ? kIpProtoICMP : nh;
    decode_transport(pkt, mapped, l4, l4_len);
}

void PcapReader::decode_transport(Packet& pkt, std::uint8_t ip_proto,
                                  const std::uint8_t* data, std::size_t len) {
    ByteReader r(data, len);
    switch (ip_proto) {
        case kIpProtoTCP: {
            pkt.protocol = Protocol::TCP;
            pkt.has_l4 = true;
            pkt.src_port = r.u16_be();
            pkt.dst_port = r.u16_be();
            r.skip(4);   // sequence number
            r.skip(4);   // acknowledgment number
            std::uint8_t data_off_flags = r.u8();  // data offset + reserved
            (void)data_off_flags;
            pkt.tcp_flags = r.u8();
            break;
        }
        case kIpProtoUDP: {
            pkt.protocol = Protocol::UDP;
            pkt.has_l4 = true;
            pkt.src_port = r.u16_be();
            pkt.dst_port = r.u16_be();
            break;
        }
        case kIpProtoICMP: {
            pkt.protocol = Protocol::ICMP;
            pkt.has_l4 = true;
            break;
        }
        default:
            pkt.protocol = Protocol::Other;
            break;
    }
}

}  // namespace npa
