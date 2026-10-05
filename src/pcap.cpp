#include "iexfh/pcap.hpp"

#include <algorithm>

namespace iexfh {

namespace {

constexpr std::size_t kGlobalHeaderSize = 24;
constexpr std::size_t kRecordHeaderSize = 16;

// A record claiming more than this is treated as corruption rather than a
// reason to allocate a quarter of a gigabyte per packet.
constexpr std::uint32_t kMaxPacketBytes = 262144;

constexpr std::uint32_t kMagicMicro = 0xa1b2c3d4u;
constexpr std::uint32_t kMagicMicroSwapped = 0xd4c3b2a1u;
constexpr std::uint32_t kMagicNano = 0xa1b23c4du;
constexpr std::uint32_t kMagicNanoSwapped = 0x4d3cb2a1u;

constexpr std::uint32_t kLinkTypeEthernet = 1;
constexpr std::uint32_t kLinkTypeRawIpv4 = 101;
constexpr std::uint32_t kLinkTypeIpv4 = 228;

// Every integer is assembled byte by byte. A captured frame sits at an
// arbitrary offset in the buffer, so casting to uint32_t* would be both
// misaligned and an aliasing violation.
std::uint32_t le32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

std::uint16_t be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<std::uint32_t>(p[0]) << 8) |
                                      static_cast<std::uint32_t>(p[1]));
}

std::uint32_t bswap32(std::uint32_t v) {
    return ((v & 0x000000ffu) << 24) | ((v & 0x0000ff00u) << 8) |
           ((v & 0x00ff0000u) >> 8) | ((v & 0xff000000u) >> 24);
}

// IPv4 + UDP, given that the IPv4 header starts at `ip_off`.
bool strip_ipv4_udp(ByteView frame, std::size_t ip_off, ByteView& out) {
    if (frame.size < ip_off + 20) return false;
    const std::uint8_t* ip = frame.data + ip_off;

    if ((ip[0] >> 4) != 4) return false;
    const std::size_t ihl = static_cast<std::size_t>(ip[0] & 0x0f) * 4;
    if (ihl < 20) return false;
    if (frame.size < ip_off + ihl) return false;

    // Offsets 6-7 are flags plus fragment offset, big-endian. 0x3fff covers the
    // more-fragments bit and all 13 offset bits; the don't-fragment bit is fine.
    if ((be16(ip + 6) & 0x3fffu) != 0) return false;

    if (ip[9] != 17) return false;  // IPPROTO_UDP

    const std::size_t udp_off = ip_off + ihl;
    if (frame.size < udp_off + 8) return false;

    const std::uint16_t udp_len = be16(frame.data + udp_off + 4);
    if (udp_len < 8) return false;

    const std::size_t claimed = static_cast<std::size_t>(udp_len) - 8;
    const std::size_t available = frame.size - (udp_off + 8);
    // A snaplen-truncated capture keeps the full on-wire UDP length in the
    // header while holding fewer bytes, so trust the buffer, not the field.
    out = ByteView{frame.data + udp_off + 8, std::min(claimed, available)};
    return true;
}

} // namespace

bool extract_udp_payload(ByteView frame, std::uint32_t link_type, ByteView& out) {
    if (frame.data == nullptr) return false;

    if (link_type == kLinkTypeRawIpv4 || link_type == kLinkTypeIpv4) {
        return strip_ipv4_udp(frame, 0, out);
    }
    if (link_type != kLinkTypeEthernet) return false;

    if (frame.size < 14) return false;
    std::uint16_t ethertype = be16(frame.data + 12);
    std::size_t ip_off = 14;
    if (ethertype == 0x8100) {
        // 802.1Q: a 4-byte tag sits where the EtherType was, so the real
        // EtherType is 4 bytes further in.
        if (frame.size < 18) return false;
        ethertype = be16(frame.data + 16);
        ip_off = 18;
    }
    if (ethertype != 0x0800) return false;
    return strip_ipv4_udp(frame, ip_off, out);
}

PcapReader::~PcapReader() { close(); }

void PcapReader::close() {
    if (file_ != nullptr) {
        std::fclose(file_);
        file_ = nullptr;
    }
}

PcapError PcapReader::open(const std::string& path) {
    close();
    swap_ = false;
    nanos_ = false;
    link_type_ = 0;
    snaplen_ = 0;
    packets_read_ = 0;
    packets_skipped_ = 0;

    file_ = std::fopen(path.c_str(), "rb");
    if (file_ == nullptr) return PcapError::CannotOpen;

    std::uint8_t hdr[kGlobalHeaderSize];
    if (std::fread(hdr, 1, kGlobalHeaderSize, file_) != kGlobalHeaderSize) {
        close();
        return PcapError::TruncatedHeader;
    }

    const std::uint32_t magic = le32(hdr);
    switch (magic) {
        case kMagicMicro: swap_ = false; nanos_ = false; break;
        case kMagicMicroSwapped: swap_ = true; nanos_ = false; break;
        case kMagicNano: swap_ = false; nanos_ = true; break;
        case kMagicNanoSwapped: swap_ = true; nanos_ = true; break;
        default:
            close();
            return PcapError::BadMagic;
    }

    // Bytes 4-15 are version_major, version_minor, thiszone and sigfigs, none
    // of which the decode path needs.
    snaplen_ = le32(hdr + 16);
    link_type_ = le32(hdr + 20);
    if (swap_) {
        snaplen_ = bswap32(snaplen_);
        link_type_ = bswap32(link_type_);
    }

    if (link_type_ != kLinkTypeEthernet && link_type_ != kLinkTypeRawIpv4 &&
        link_type_ != kLinkTypeIpv4) {
        close();
        return PcapError::UnsupportedLinkType;
    }
    return PcapError::Ok;
}

PcapError PcapReader::next_packet(PcapPacket& out) {
    if (file_ == nullptr) return PcapError::CannotOpen;

    for (;;) {
        std::uint8_t rec[kRecordHeaderSize];
        const std::size_t got = std::fread(rec, 1, kRecordHeaderSize, file_);
        if (got == 0) return PcapError::EndOfFile;
        if (got != kRecordHeaderSize) return PcapError::TruncatedHeader;

        std::uint32_t ts_sec = le32(rec);
        std::uint32_t ts_frac = le32(rec + 4);
        std::uint32_t incl_len = le32(rec + 8);
        std::uint32_t orig_len = le32(rec + 12);
        if (swap_) {
            ts_sec = bswap32(ts_sec);
            ts_frac = bswap32(ts_frac);
            incl_len = bswap32(incl_len);
            orig_len = bswap32(orig_len);
        }

        if (incl_len > kMaxPacketBytes) return PcapError::TruncatedPacket;

        if (buffer_.size() < incl_len) buffer_.resize(incl_len);
        if (incl_len != 0 &&
            std::fread(buffer_.data(), 1, incl_len, file_) != incl_len) {
            return PcapError::TruncatedPacket;
        }

        ByteView frame{buffer_.data(), incl_len};
        ByteView payload;
        if (!extract_udp_payload(frame, link_type_, payload)) {
            ++packets_skipped_;
            continue;
        }

        out.capture_time = static_cast<Timestamp>(ts_sec) * 1000000000 +
                           static_cast<Timestamp>(nanos_ ? ts_frac
                                                         : ts_frac * 1000ull);
        out.payload = payload;
        out.wire_length = orig_len;
        ++packets_read_;
        return PcapError::Ok;
    }
}

} // namespace iexfh
