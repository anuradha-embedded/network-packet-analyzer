#ifndef NPA_PACKET_HPP
#define NPA_PACKET_HPP

#include <array>
#include <cstdint>
#include <string>

namespace npa {

// Layer-3/4 protocol identifiers used throughout the analyzer. `Other` is the
// catch-all bucket for anything we decode the network layer of but not the
// transport layer, or for non-IP link payloads.
enum class Protocol { TCP, UDP, ICMP, Other };

const char* protocol_name(Protocol p);

// EtherType values we care about (host order, after decode).
constexpr std::uint16_t kEtherTypeIPv4 = 0x0800;
constexpr std::uint16_t kEtherTypeIPv6 = 0x86DD;
constexpr std::uint16_t kEtherTypeARP = 0x0806;

// IP protocol numbers.
constexpr std::uint8_t kIpProtoICMP = 1;
constexpr std::uint8_t kIpProtoTCP = 6;
constexpr std::uint8_t kIpProtoUDP = 17;
constexpr std::uint8_t kIpProtoICMPv6 = 58;

// TCP control-flag bit masks.
constexpr std::uint8_t kTcpFin = 0x01;
constexpr std::uint8_t kTcpSyn = 0x02;
constexpr std::uint8_t kTcpRst = 0x04;
constexpr std::uint8_t kTcpPsh = 0x08;
constexpr std::uint8_t kTcpAck = 0x10;
constexpr std::uint8_t kTcpUrg = 0x20;

// A fully decoded packet. Fields that do not apply to a given packet keep
// their default/empty value; `has_l3` and `has_l4` make the decode depth
// explicit so callers do not misread defaults as real data.
struct Packet {
    // Capture metadata.
    std::uint64_t index = 0;        // 0-based position within the capture
    std::uint32_t ts_sec = 0;       // record timestamp, seconds
    std::uint32_t ts_usec = 0;      // record timestamp, micro/nanoseconds
    std::uint32_t captured_len = 0; // bytes actually stored (snaplen-limited)
    std::uint32_t original_len = 0; // bytes on the wire

    // Link layer (Ethernet II).
    std::array<std::uint8_t, 6> src_mac{};
    std::array<std::uint8_t, 6> dst_mac{};
    std::uint16_t ethertype = 0;

    // Network layer.
    bool has_l3 = false;
    std::uint8_t ip_version = 0;    // 4 or 6
    std::string src_ip;
    std::string dst_ip;

    // Transport layer.
    bool has_l4 = false;
    Protocol protocol = Protocol::Other;
    std::uint16_t src_port = 0;
    std::uint16_t dst_port = 0;
    std::uint8_t tcp_flags = 0;     // only meaningful for TCP

    double timestamp_seconds() const {
        return static_cast<double>(ts_sec) +
               static_cast<double>(ts_usec) / 1'000'000.0;
    }

    // Human-readable TCP flag string, e.g. "SYN ACK". Empty for non-TCP.
    std::string tcp_flag_string() const;
};

std::string mac_to_string(const std::array<std::uint8_t, 6>& mac);

}  // namespace npa

#endif  // NPA_PACKET_HPP
