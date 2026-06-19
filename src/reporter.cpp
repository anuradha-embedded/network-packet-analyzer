#include "reporter.hpp"

#include <cstdio>
#include <iomanip>
#include <sstream>

namespace npa {

namespace {

std::string format_bytes(std::uint64_t bytes) {
    static const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    char buf[32];
    if (unit == 0) {
        std::snprintf(buf, sizeof(buf), "%llu %s",
                      static_cast<unsigned long long>(bytes), units[unit]);
    } else {
        std::snprintf(buf, sizeof(buf), "%.2f %s", value, units[unit]);
    }
    return std::string(buf);
}

// Escapes a string for inclusion in a JSON document. Our keys are IPs and
// numbers, but quoting them properly keeps the output strictly valid.
std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (char c : s) {
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\t':
                out += "\\t";
                break;
            case '\r':
                out += "\\r";
                break;
            default:
                out += c;
                break;
        }
    }
    return out;
}

void write_protocol_row(std::ostream& os, const char* name,
                        std::uint64_t count, double pct) {
    std::ostringstream pctbuf;
    pctbuf << std::fixed << std::setprecision(1) << pct << "%";
    os << "  " << std::left << std::setw(8) << name << std::right
       << std::setw(10) << count << std::setw(10) << pctbuf.str() << "\n";
}

}  // namespace

void write_text_report(std::ostream& os, const Report& report,
                       std::size_t skipped_records) {
    os << "Network Packet Analyzer - Capture Report\n";
    os << "========================================\n\n";

    os << "Summary\n";
    os << "-------\n";
    os << "  Total packets    : " << report.total_packets << "\n";
    os << "  Total bytes      : " << report.total_bytes << " ("
       << format_bytes(report.total_bytes) << ")\n";
    {
        std::ostringstream dur;
        dur << std::fixed << std::setprecision(6) << report.duration_seconds;
        os << "  Capture duration : " << dur.str() << " s\n";
    }
    if (skipped_records > 0) {
        os << "  Undecoded records: " << skipped_records << "\n";
    }
    os << "\n";

    os << "Protocol distribution\n";
    os << "---------------------\n";
    write_protocol_row(os, "TCP", report.tcp_packets,
                       report.percent(report.tcp_packets));
    write_protocol_row(os, "UDP", report.udp_packets,
                       report.percent(report.udp_packets));
    write_protocol_row(os, "ICMP", report.icmp_packets,
                       report.percent(report.icmp_packets));
    write_protocol_row(os, "Other", report.other_packets,
                       report.percent(report.other_packets));
    os << "\n";

    auto dump_talkers = [&](const char* title,
                            const std::vector<RankEntry>& entries) {
        os << title << "\n";
        for (std::size_t i = 0; i < std::string(title).size(); ++i) os << '-';
        os << "\n";
        if (entries.empty()) {
            os << "  (none)\n";
        }
        for (const auto& e : entries) {
            os << "  " << std::left << std::setw(40) << e.key << std::right
               << std::setw(8) << e.packets << " pkts " << std::setw(12)
               << e.bytes << " bytes\n";
        }
        os << "\n";
    };

    dump_talkers("Top source addresses", report.top_sources);
    dump_talkers("Top destination addresses", report.top_dests);

    os << "Top destination ports\n";
    os << "---------------------\n";
    if (report.top_ports.empty()) {
        os << "  (none)\n";
    }
    for (const auto& e : report.top_ports) {
        os << "  port " << std::left << std::setw(8) << e.key << std::right
           << std::setw(8) << e.packets << " pkts " << std::setw(12) << e.bytes
           << " bytes\n";
    }
    os << "\n";
}

void write_json_report(std::ostream& os, const Report& report,
                       std::size_t skipped_records) {
    auto array = [&](const char* name,
                     const std::vector<RankEntry>& entries) {
        os << "  \"" << name << "\": [";
        for (std::size_t i = 0; i < entries.size(); ++i) {
            const auto& e = entries[i];
            os << (i == 0 ? "\n" : ",\n");
            os << "    {\"key\": \"" << json_escape(e.key)
               << "\", \"packets\": " << e.packets << ", \"bytes\": "
               << e.bytes << "}";
        }
        if (!entries.empty()) os << "\n  ";
        os << "]";
    };

    os << "{\n";
    os << "  \"total_packets\": " << report.total_packets << ",\n";
    os << "  \"total_bytes\": " << report.total_bytes << ",\n";
    os << "  \"undecoded_records\": " << skipped_records << ",\n";
    {
        std::ostringstream dur;
        dur << std::fixed << std::setprecision(6) << report.duration_seconds;
        os << "  \"duration_seconds\": " << dur.str() << ",\n";
    }
    os << "  \"protocols\": {\n";
    os << "    \"tcp\": " << report.tcp_packets << ",\n";
    os << "    \"udp\": " << report.udp_packets << ",\n";
    os << "    \"icmp\": " << report.icmp_packets << ",\n";
    os << "    \"other\": " << report.other_packets << "\n";
    os << "  },\n";
    array("top_sources", report.top_sources);
    os << ",\n";
    array("top_dests", report.top_dests);
    os << ",\n";
    array("top_ports", report.top_ports);
    os << "\n";
    os << "}\n";
}

void write_packet_line(std::ostream& os, const Packet& pkt) {
    std::ostringstream ts;
    ts << std::fixed << std::setprecision(6) << pkt.timestamp_seconds();

    os << "#" << std::setw(5) << std::left << pkt.index << std::right << " "
       << ts.str() << "  " << std::setw(5) << pkt.original_len << "B  ";

    if (!pkt.has_l3) {
        os << "ethertype=0x" << std::hex << std::setw(4) << std::setfill('0')
           << pkt.ethertype << std::dec << std::setfill(' ')
           << " " << mac_to_string(pkt.src_mac) << " -> "
           << mac_to_string(pkt.dst_mac) << "\n";
        return;
    }

    os << std::setw(5) << std::left << protocol_name(pkt.protocol)
       << std::right << " ";

    if (pkt.has_l4 &&
        (pkt.protocol == Protocol::TCP || pkt.protocol == Protocol::UDP)) {
        os << pkt.src_ip << ":" << pkt.src_port << " -> " << pkt.dst_ip << ":"
           << pkt.dst_port;
    } else {
        os << pkt.src_ip << " -> " << pkt.dst_ip;
    }

    if (pkt.protocol == Protocol::TCP) {
        std::string flags = pkt.tcp_flag_string();
        if (!flags.empty()) os << " [" << flags << "]";
    }
    os << "\n";
}

}  // namespace npa
