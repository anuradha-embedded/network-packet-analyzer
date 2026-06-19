#ifndef NPA_ANALYZER_HPP
#define NPA_ANALYZER_HPP

#include <cstdint>
#include <string>
#include <vector>

#include "packet.hpp"

namespace npa {

// A name/IP keyed counter pair used for the talker and port rankings.
struct RankEntry {
    std::string key;
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
};

// Aggregated statistics over a sequence of decoded packets. The analyzer is
// pure: feeding the same packets always produces the same report, which keeps
// it trivially testable.
struct Report {
    std::uint64_t total_packets = 0;
    std::uint64_t total_bytes = 0;

    std::uint64_t tcp_packets = 0;
    std::uint64_t udp_packets = 0;
    std::uint64_t icmp_packets = 0;
    std::uint64_t other_packets = 0;

    double first_timestamp = 0.0;
    double last_timestamp = 0.0;
    double duration_seconds = 0.0;

    std::vector<RankEntry> top_sources;  // by packet count, descending
    std::vector<RankEntry> top_dests;
    std::vector<RankEntry> top_ports;

    double percent(std::uint64_t count) const {
        if (total_packets == 0) return 0.0;
        return 100.0 * static_cast<double>(count) /
               static_cast<double>(total_packets);
    }
};

// Builds a Report from already-decoded packets. `top_n` bounds the length of
// each ranking list. A `filter` of anything other than Protocol::Other-as-all
// is applied via the separate filtering helper before analysis; this function
// itself counts every packet handed to it.
Report analyze(const std::vector<Packet>& packets, std::size_t top_n);

// Returns the subset of `packets` whose transport protocol matches `proto`.
std::vector<Packet> filter_by_protocol(const std::vector<Packet>& packets,
                                        Protocol proto);

}  // namespace npa

#endif  // NPA_ANALYZER_HPP
