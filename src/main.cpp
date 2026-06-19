#include <cstdlib>
#include <iostream>
#include <string>

#include "analyzer.hpp"
#include "packet.hpp"
#include "pcap_reader.hpp"
#include "reporter.hpp"

namespace {

struct Options {
    std::string path;
    std::size_t top_n = 5;
    bool have_filter = false;
    npa::Protocol filter = npa::Protocol::Other;
    bool json = false;
    bool verbose = false;
};

void print_usage(std::ostream& os, const char* prog) {
    os << "Usage: " << prog << " [options] <capture.pcap>\n"
       << "\n"
       << "A dependency-free libpcap reader that decodes Ethernet/IP/TCP/UDP\n"
       << "and reports traffic statistics.\n"
       << "\n"
       << "Options:\n"
       << "  --top N            number of entries in each ranking (default 5)\n"
       << "  --filter PROTO     keep only tcp | udp | icmp packets\n"
       << "  --report FORMAT    output format: text (default) | json\n"
       << "  -v, --verbose      print a one-line summary for every packet\n"
       << "  -h, --help         show this help and exit\n";
}

// Minimal hand-rolled option parser. Returns true on success; on failure it
// prints a diagnostic and the caller should exit non-zero.
bool parse_args(int argc, char** argv, Options& opts) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next_value = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "error: " << name << " requires a value\n";
                return std::string();
            }
            return argv[++i];
        };

        if (arg == "-h" || arg == "--help") {
            print_usage(std::cout, argv[0]);
            std::exit(EXIT_SUCCESS);
        } else if (arg == "-v" || arg == "--verbose") {
            opts.verbose = true;
        } else if (arg == "--top") {
            std::string v = next_value("--top");
            if (v.empty()) return false;
            try {
                long n = std::stol(v);
                if (n < 0) throw std::out_of_range("negative");
                opts.top_n = static_cast<std::size_t>(n);
            } catch (const std::exception&) {
                std::cerr << "error: invalid value for --top: " << v << "\n";
                return false;
            }
        } else if (arg == "--filter") {
            std::string v = next_value("--filter");
            if (v.empty()) return false;
            if (v == "tcp") {
                opts.filter = npa::Protocol::TCP;
            } else if (v == "udp") {
                opts.filter = npa::Protocol::UDP;
            } else if (v == "icmp") {
                opts.filter = npa::Protocol::ICMP;
            } else {
                std::cerr << "error: unknown filter '" << v
                          << "' (expected tcp|udp|icmp)\n";
                return false;
            }
            opts.have_filter = true;
        } else if (arg == "--report") {
            std::string v = next_value("--report");
            if (v.empty()) return false;
            if (v == "json") {
                opts.json = true;
            } else if (v == "text") {
                opts.json = false;
            } else {
                std::cerr << "error: unknown report format '" << v
                          << "' (expected text|json)\n";
                return false;
            }
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "error: unknown option '" << arg << "'\n";
            return false;
        } else {
            if (!opts.path.empty()) {
                std::cerr << "error: multiple input files given\n";
                return false;
            }
            opts.path = arg;
        }
    }

    if (opts.path.empty()) {
        std::cerr << "error: no capture file given\n";
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    Options opts;
    if (!parse_args(argc, argv, opts)) {
        print_usage(std::cerr, argv[0]);
        return EXIT_FAILURE;
    }

    try {
        npa::PcapReader reader(opts.path);
        const std::vector<npa::Packet>& all = reader.packets();

        const std::vector<npa::Packet>* selected = &all;
        std::vector<npa::Packet> filtered;
        if (opts.have_filter) {
            filtered = npa::filter_by_protocol(all, opts.filter);
            selected = &filtered;
        }

        if (opts.verbose) {
            for (const npa::Packet& p : *selected) {
                npa::write_packet_line(std::cout, p);
            }
            std::cout << "\n";
        }

        npa::Report report = npa::analyze(*selected, opts.top_n);
        if (opts.json) {
            npa::write_json_report(std::cout, report, reader.skipped_records());
        } else {
            npa::write_text_report(std::cout, report, reader.skipped_records());
        }
    } catch (const std::exception& ex) {
        std::cerr << "error: " << ex.what() << "\n";
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
