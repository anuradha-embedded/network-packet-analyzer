#include "analyzer.hpp"

#include <algorithm>
#include <unordered_map>

namespace npa {

namespace {

// Sorts a key->RankEntry map into a descending-by-packets vector, trimmed to
// `top_n`. Ties break by byte count, then key, so the order is deterministic.
std::vector<RankEntry> rank(
    const std::unordered_map<std::string, RankEntry>& counts,
    std::size_t top_n) {
    std::vector<RankEntry> entries;
    entries.reserve(counts.size());
    for (const auto& kv : counts) {
        entries.push_back(kv.second);
    }
    std::sort(entries.begin(), entries.end(),
              [](const RankEntry& a, const RankEntry& b) {
                  if (a.packets != b.packets) return a.packets > b.packets;
                  if (a.bytes != b.bytes) return a.bytes > b.bytes;
                  return a.key < b.key;
              });
    if (entries.size() > top_n) {
        entries.resize(top_n);
    }
    return entries;
}

}  // namespace

Report analyze(const std::vector<Packet>& packets, std::size_t top_n) {
    Report report;
    report.total_packets = packets.size();

    std::unordered_map<std::string, RankEntry> sources;
    std::unordered_map<std::string, RankEntry> dests;
    std::unordered_map<std::string, RankEntry> ports;

    bool seen_ts = false;
    for (const Packet& p : packets) {
        report.total_bytes += p.original_len;

        switch (p.protocol) {
            case Protocol::TCP:
                ++report.tcp_packets;
                break;
            case Protocol::UDP:
                ++report.udp_packets;
                break;
            case Protocol::ICMP:
                ++report.icmp_packets;
                break;
            case Protocol::Other:
            default:
                ++report.other_packets;
                break;
        }

        double ts = p.timestamp_seconds();
        if (!seen_ts) {
            report.first_timestamp = ts;
            report.last_timestamp = ts;
            seen_ts = true;
        } else {
            report.first_timestamp = std::min(report.first_timestamp, ts);
            report.last_timestamp = std::max(report.last_timestamp, ts);
        }

        if (p.has_l3) {
            auto& s = sources[p.src_ip];
            s.key = p.src_ip;
            s.packets += 1;
            s.bytes += p.original_len;

            auto& d = dests[p.dst_ip];
            d.key = p.dst_ip;
            d.packets += 1;
            d.bytes += p.original_len;
        }

        if (p.has_l4 &&
            (p.protocol == Protocol::TCP || p.protocol == Protocol::UDP)) {
            // Track the destination port, which is the conventional "service"
            // side of a flow.
            std::string key = std::to_string(p.dst_port);
            auto& e = ports[key];
            e.key = key;
            e.packets += 1;
            e.bytes += p.original_len;
        }
    }

    report.duration_seconds = report.last_timestamp - report.first_timestamp;
    if (report.duration_seconds < 0.0) report.duration_seconds = 0.0;

    report.top_sources = rank(sources, top_n);
    report.top_dests = rank(dests, top_n);
    report.top_ports = rank(ports, top_n);
    return report;
}

std::vector<Packet> filter_by_protocol(const std::vector<Packet>& packets,
                                        Protocol proto) {
    std::vector<Packet> out;
    out.reserve(packets.size());
    for (const Packet& p : packets) {
        if (p.protocol == proto) {
            out.push_back(p);
        }
    }
    return out;
}

}  // namespace npa
