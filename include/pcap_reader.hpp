#ifndef NPA_PCAP_READER_HPP
#define NPA_PCAP_READER_HPP

#include <cstdint>
#include <string>
#include <vector>

#include "packet.hpp"

namespace npa {

// Link-layer header types from the libpcap LINKTYPE registry. Only the ones we
// can decode are enumerated; everything else is treated as raw/opaque.
enum class LinkType : std::uint32_t {
    Ethernet = 1,
    Raw = 101,
    Null = 0,
    Unknown = 0xFFFFFFFF,
};

// Parsed global header of a classic libpcap file. `swapped` records whether the
// file was written in the opposite byte order to ours, which determines how
// every subsequent length field is interpreted.
struct PcapFileHeader {
    std::uint32_t magic = 0;
    std::uint16_t version_major = 0;
    std::uint16_t version_minor = 0;
    std::int32_t thiszone = 0;
    std::uint32_t sigfigs = 0;
    std::uint32_t snaplen = 0;
    LinkType link_type = LinkType::Unknown;
    bool swapped = false;       // true if file endianness != reader endianness
    bool nanosecond = false;    // true for the nanosecond-resolution magic
};

// Parses a classic (.pcap) libpcap capture file from a byte buffer, handling
// both magic-number byte orders and the microsecond/nanosecond timestamp
// variants. The link-layer payload of each record is decoded down to L4.
class PcapReader {
public:
    // Loads and fully parses the file at `path`. Throws std::runtime_error on
    // any structural problem (missing file, truncated header, bad magic).
    explicit PcapReader(const std::string& path);

    // Parses an in-memory buffer (used by the tests and tooling).
    explicit PcapReader(std::vector<std::uint8_t> buffer);

    const PcapFileHeader& header() const noexcept { return header_; }
    const std::vector<Packet>& packets() const noexcept { return packets_; }

    // Number of record headers that were present but whose payload could not
    // be decoded (truncated capture, unsupported link type, etc.).
    std::size_t skipped_records() const noexcept { return skipped_; }

private:
    void parse();
    void parse_global_header();
    void decode_link_layer(Packet& pkt, const std::uint8_t* data,
                           std::size_t len);
    void decode_ethernet(Packet& pkt, const std::uint8_t* data,
                         std::size_t len);
    void decode_ipv4(Packet& pkt, const std::uint8_t* data, std::size_t len);
    void decode_ipv6(Packet& pkt, const std::uint8_t* data, std::size_t len);
    void decode_transport(Packet& pkt, std::uint8_t ip_proto,
                          const std::uint8_t* data, std::size_t len);

    std::vector<std::uint8_t> buffer_;
    PcapFileHeader header_;
    std::vector<Packet> packets_;
    std::size_t skipped_ = 0;
};

// Reads an entire file into memory. Throws std::runtime_error on failure.
std::vector<std::uint8_t> read_file(const std::string& path);

}  // namespace npa

#endif  // NPA_PCAP_READER_HPP
