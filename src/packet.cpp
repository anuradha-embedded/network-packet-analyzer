#include "packet.hpp"

#include <cstdio>

namespace npa {

const char* protocol_name(Protocol p) {
    switch (p) {
        case Protocol::TCP:
            return "TCP";
        case Protocol::UDP:
            return "UDP";
        case Protocol::ICMP:
            return "ICMP";
        case Protocol::Other:
        default:
            return "Other";
    }
}

std::string mac_to_string(const std::array<std::uint8_t, 6>& mac) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0],
                  mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buf);
}

std::string Packet::tcp_flag_string() const {
    if (protocol != Protocol::TCP) {
        return std::string();
    }
    std::string out;
    auto add = [&](std::uint8_t mask, const char* name) {
        if (tcp_flags & mask) {
            if (!out.empty()) out += ' ';
            out += name;
        }
    };
    add(kTcpSyn, "SYN");
    add(kTcpAck, "ACK");
    add(kTcpFin, "FIN");
    add(kTcpRst, "RST");
    add(kTcpPsh, "PSH");
    add(kTcpUrg, "URG");
    return out;
}

}  // namespace npa
