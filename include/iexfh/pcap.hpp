// Minimal reader for classic libpcap capture files, which is the format IEX
// publishes its historical DEEP data in.
#ifndef IEXFH_PCAP_HPP
#define IEXFH_PCAP_HPP

#include "iexfh/types.hpp"
#include <cstdio>
#include <string>
#include <vector>

namespace iexfh {

struct PcapPacket {
    Timestamp capture_time = 0;  // nanoseconds since epoch
    ByteView payload;            // UDP payload, which is one IEX-TP segment
    std::size_t wire_length = 0; // original on-wire length before any snaplen cut
};

enum class PcapError : std::uint8_t {
    Ok = 0,
    EndOfFile,
    CannotOpen,
    BadMagic,
    UnsupportedLinkType,
    TruncatedHeader,
    TruncatedPacket,
    NotUdp,            // packet is not IPv4/UDP, caller should skip it
};

// Reads packets one at a time and strips Ethernet/IPv4/UDP so the caller gets
// the payload. The returned ByteView points into the reader's own buffer and
// stays valid only until the next next_packet() call.
class PcapReader {
public:
    PcapReader() = default;
    ~PcapReader();
    PcapReader(const PcapReader&) = delete;
    PcapReader& operator=(const PcapReader&) = delete;

    PcapError open(const std::string& path);
    // Reads the next packet carrying a UDP payload, skipping non-UDP packets.
    PcapError next_packet(PcapPacket& out);
    void close();

    bool nanosecond_resolution() const { return nanos_; }
    std::uint32_t link_type() const { return link_type_; }
    std::uint64_t packets_read() const { return packets_read_; }
    std::uint64_t packets_skipped() const { return packets_skipped_; }

private:
    std::FILE* file_ = nullptr;
    bool swap_ = false;
    bool nanos_ = false;
    std::uint32_t link_type_ = 0;
    std::uint32_t snaplen_ = 0;
    std::vector<std::uint8_t> buffer_;
    std::uint64_t packets_read_ = 0;
    std::uint64_t packets_skipped_ = 0;
};

// Strips Ethernet + IPv4 + UDP headers from a captured frame. Returns false if
// the frame is not IPv4/UDP or is too short to hold those headers.
bool extract_udp_payload(ByteView frame, std::uint32_t link_type, ByteView& out);

} // namespace iexfh

#endif
