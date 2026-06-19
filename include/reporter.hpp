#ifndef NPA_REPORTER_HPP
#define NPA_REPORTER_HPP

#include <ostream>
#include <vector>

#include "analyzer.hpp"
#include "packet.hpp"

namespace npa {

// Renders a Report as a human-readable text table.
void write_text_report(std::ostream& os, const Report& report,
                       std::size_t skipped_records);

// Renders a Report as a compact, hand-rolled JSON document. We emit JSON by
// hand to honour the no-dependency constraint; the output is valid and stable.
void write_json_report(std::ostream& os, const Report& report,
                       std::size_t skipped_records);

// Prints a one-line summary per packet, tcpdump-style, for verbose mode.
void write_packet_line(std::ostream& os, const Packet& pkt);

}  // namespace npa

#endif  // NPA_REPORTER_HPP
