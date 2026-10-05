// Tests for the libpcap reader and the Ethernet/IPv4/UDP stripper. Fixture
// captures are built byte by byte here so every offset under test is visible.
#include "framework.hpp"

#include "iexfh/pcap.hpp"

#include <cstdio>
#include <string>
#include <vector>

using namespace iexfh;

namespace {

using Bytes = std::vector<std::uint8_t>;

// PcapError has no std::to_string, so CHECK_EQ sees ints.
int ec(PcapError e) { return static_cast<int>(e); }

void put_le16(Bytes& b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v & 0xff));
    b.push_back(static_cast<std::uint8_t>(v >> 8));
}

void put_be16(Bytes& b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v >> 8));
    b.push_back(static_cast<std::uint8_t>(v & 0xff));
}

void put_le32(Bytes& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) {
        b.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xff));
    }
}

void put_be32(Bytes& b, std::uint32_t v) {
    for (int i = 3; i >= 0; --i) {
        b.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xff));
    }
}

// `swap` means the file is written in the opposite byte order to the magic the
// reader treats as native, so every field after the magic goes out big-endian.
void put32(Bytes& b, std::uint32_t v, bool swap) {
    if (swap) {
        put_be32(b, v);
    } else {
        put_le32(b, v);
    }
}

void put16(Bytes& b, std::uint16_t v, bool swap) {
    if (swap) {
        put_be16(b, v);
    } else {
        put_le16(b, v);
    }
}

constexpr std::uint32_t kMagicMicro = 0xa1b2c3d4u;
constexpr std::uint32_t kMagicMicroSwapped = 0xd4c3b2a1u;
constexpr std::uint32_t kMagicNano = 0xa1b23c4du;
constexpr std::uint32_t kMagicNanoSwapped = 0x4d3cb2a1u;

bool magic_is_swapped(std::uint32_t magic) {
    return magic == kMagicMicroSwapped || magic == kMagicNanoSwapped;
}

Bytes global_header(std::uint32_t magic, std::uint32_t link_type) {
    const bool swap = magic_is_swapped(magic);
    Bytes b;
    // The magic itself is always the literal constant in little-endian order,
    // which is what distinguishes the four flavours on disk.
    put_le32(b, magic);
    put16(b, 2, swap);      // version_major
    put16(b, 4, swap);      // version_minor
    put32(b, 0, swap);      // thiszone
    put32(b, 0, swap);      // sigfigs
    put32(b, 65535, swap);  // snaplen
    put32(b, link_type, swap);
    return b;
}

void append_record(Bytes& out, std::uint32_t magic, std::uint32_t ts_sec,
                   std::uint32_t ts_frac, const Bytes& frame,
                   std::uint32_t orig_len_override = 0) {
    const bool swap = magic_is_swapped(magic);
    put32(out, ts_sec, swap);
    put32(out, ts_frac, swap);
    put32(out, static_cast<std::uint32_t>(frame.size()), swap);
    put32(out, orig_len_override != 0
                   ? orig_len_override
                   : static_cast<std::uint32_t>(frame.size()),
          swap);
    out.insert(out.end(), frame.begin(), frame.end());
}

struct FrameSpec {
    Bytes payload;
    bool ethernet = true;
    bool vlan = false;
    std::uint16_t ethertype = 0x0800;
    std::uint8_t ip_version = 4;
    std::uint8_t protocol = 17;  // UDP
    std::size_t ihl = 20;
    std::uint16_t flags_frag = 0;
    int udp_length_override = -1;  // -1 means write the correct length
    int truncate_to = -1;          // cut the finished frame to this many bytes
};

Bytes build_frame(const FrameSpec& s) {
    Bytes b;
    if (s.ethernet) {
        const std::uint8_t dst[6] = {0x01, 0x00, 0x5e, 0x57, 0x15, 0x04};
        const std::uint8_t src[6] = {0x02, 0, 0, 0, 0, 0x01};
        b.insert(b.end(), dst, dst + 6);
        b.insert(b.end(), src, src + 6);
        if (s.vlan) {
            put_be16(b, 0x8100);
            put_be16(b, 0x0064);  // priority 0, VLAN id 100
        }
        put_be16(b, s.ethertype);
    }

    const std::size_t udp_len = 8 + s.payload.size();
    b.push_back(static_cast<std::uint8_t>((s.ip_version << 4) |
                                          ((s.ihl / 4) & 0x0f)));
    b.push_back(0);  // DSCP/ECN
    put_be16(b, static_cast<std::uint16_t>(s.ihl + udp_len));
    put_be16(b, 0x1234);  // identification
    put_be16(b, s.flags_frag);
    b.push_back(64);  // TTL
    b.push_back(s.protocol);
    put_be16(b, 0);  // header checksum, which the reader does not verify
    const std::uint8_t sip[4] = {10, 0, 0, 1};
    const std::uint8_t dip[4] = {233, 215, 21, 4};
    b.insert(b.end(), sip, sip + 4);
    b.insert(b.end(), dip, dip + 4);
    // IPv4 options, as NOPs, whenever IHL says the header is longer than 20.
    for (std::size_t i = 20; i < s.ihl; ++i) b.push_back(0x01);

    put_be16(b, 50123);
    put_be16(b, 10378);
    put_be16(b, s.udp_length_override >= 0
                    ? static_cast<std::uint16_t>(s.udp_length_override)
                    : static_cast<std::uint16_t>(udp_len));
    put_be16(b, 0);  // UDP checksum 0 is legal over IPv4
    b.insert(b.end(), s.payload.begin(), s.payload.end());

    if (s.truncate_to >= 0 &&
        static_cast<std::size_t>(s.truncate_to) < b.size()) {
        b.resize(static_cast<std::size_t>(s.truncate_to));
    }
    return b;
}

Bytes payload_of(std::size_t n, std::uint8_t first = 0xA0) {
    Bytes p;
    for (std::size_t i = 0; i < n; ++i) {
        p.push_back(static_cast<std::uint8_t>(first + i));
    }
    return p;
}

ByteView view(const Bytes& b) { return ByteView{b.data(), b.size()}; }

// Writes a fixture to disk and deletes it again when the test ends.
class TempFile {
public:
    explicit TempFile(const Bytes& bytes) {
        const char* generated = std::tmpnam(nullptr);
        path_ = generated != nullptr ? std::string(generated)
                                     : std::string("iexfh_pcap_fixture.tmp");
        std::FILE* fh = std::fopen(path_.c_str(), "wb");
        if (fh == nullptr) {
            path_.clear();
            return;
        }
        if (!bytes.empty()) {
            std::fwrite(bytes.data(), 1, bytes.size(), fh);
        }
        std::fclose(fh);
    }
    ~TempFile() {
        if (!path_.empty()) std::remove(path_.c_str());
    }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    const std::string& path() const { return path_; }

private:
    std::string path_;
};

// A one-packet capture with a 12-byte payload, for the magic-number tests.
Bytes one_packet_file(std::uint32_t magic, std::uint32_t ts_sec,
                      std::uint32_t ts_frac) {
    FrameSpec spec;
    spec.payload = payload_of(12);
    Bytes file = global_header(magic, 1);
    append_record(file, magic, ts_sec, ts_frac, build_frame(spec));
    return file;
}

// data/tiny.pcap is generated by tools/make_pcap.py; tests may run from the
// repo root or from a build directory one level down.
std::string tiny_pcap_path() {
    const char* candidates[] = {"data/tiny.pcap", "../data/tiny.pcap",
                                "../../data/tiny.pcap"};
    for (const char* c : candidates) {
        std::FILE* fh = std::fopen(c, "rb");
        if (fh != nullptr) {
            std::fclose(fh);
            return std::string(c);
        }
    }
    return std::string();
}

}  // namespace

TEST(pcap_micro_native_magic) {
    TempFile f(one_packet_file(kMagicMicro, 100, 0));
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    CHECK_EQ(r.nanosecond_resolution(), false);
    CHECK_EQ(r.link_type(), static_cast<std::uint32_t>(1));
}

TEST(pcap_micro_swapped_magic) {
    TempFile f(one_packet_file(kMagicMicroSwapped, 100, 0));
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    CHECK_EQ(r.nanosecond_resolution(), false);
    CHECK_EQ(r.link_type(), static_cast<std::uint32_t>(1));
}

TEST(pcap_nano_native_magic) {
    TempFile f(one_packet_file(kMagicNano, 100, 0));
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    CHECK_EQ(r.nanosecond_resolution(), true);
}

TEST(pcap_nano_swapped_magic) {
    TempFile f(one_packet_file(kMagicNanoSwapped, 100, 0));
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    CHECK_EQ(r.nanosecond_resolution(), true);
}

TEST(pcap_bad_magic_rejected) {
    Bytes file = global_header(kMagicMicro, 1);
    file[0] = 0xde;
    file[1] = 0xad;
    file[2] = 0xbe;
    file[3] = 0xef;
    TempFile f(file);
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::BadMagic));
}

TEST(pcap_missing_file_cannot_open) {
    PcapReader r;
    CHECK_EQ(ec(r.open("no/such/directory/missing.pcap")),
             ec(PcapError::CannotOpen));
}

TEST(pcap_unsupported_link_type_rejected) {
    TempFile f(global_header(kMagicMicro, 113));  // Linux cooked capture
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::UnsupportedLinkType));
}

TEST(pcap_raw_ipv4_link_types_accepted) {
    TempFile a(global_header(kMagicMicro, 101));
    PcapReader r1;
    CHECK_EQ(ec(r1.open(a.path())), ec(PcapError::Ok));
    CHECK_EQ(r1.link_type(), static_cast<std::uint32_t>(101));

    TempFile b(global_header(kMagicMicro, 228));
    PcapReader r2;
    CHECK_EQ(ec(r2.open(b.path())), ec(PcapError::Ok));
    CHECK_EQ(r2.link_type(), static_cast<std::uint32_t>(228));
}

TEST(pcap_truncated_global_header) {
    Bytes file = global_header(kMagicMicro, 1);
    file.resize(13);
    TempFile f(file);
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::TruncatedHeader));

    TempFile empty(Bytes{});
    PcapReader r2;
    CHECK_EQ(ec(r2.open(empty.path())), ec(PcapError::TruncatedHeader));
}

TEST(pcap_truncated_record_header) {
    Bytes file = global_header(kMagicMicro, 1);
    put_le32(file, 7);  // seven bytes of a sixteen byte record header
    put_le32(file, 0);
    TempFile f(file);
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::TruncatedHeader));
}

TEST(pcap_truncated_packet_data) {
    FrameSpec spec;
    spec.payload = payload_of(16);
    Bytes frame = build_frame(spec);
    Bytes file = global_header(kMagicMicro, 1);
    append_record(file, kMagicMicro, 1, 0, frame);
    file.resize(file.size() - 10);  // drop the tail of the captured frame
    TempFile f(file);
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::TruncatedPacket));
}

TEST(pcap_absurd_incl_len_rejected_without_allocating) {
    Bytes file = global_header(kMagicMicro, 1);
    put_le32(file, 1);
    put_le32(file, 0);
    put_le32(file, 4000000000u);  // far beyond any real snaplen
    put_le32(file, 4000000000u);
    TempFile f(file);
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::TruncatedPacket));
}

TEST(pcap_capture_time_microseconds) {
    TempFile f(one_packet_file(kMagicMicro, 1700000000, 123456));
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(p.capture_time,
             static_cast<Timestamp>(1700000000) * 1000000000 + 123456000);
}

TEST(pcap_capture_time_nanoseconds) {
    TempFile f(one_packet_file(kMagicNano, 1700000000, 123456789));
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(p.capture_time,
             static_cast<Timestamp>(1700000000) * 1000000000 + 123456789);
}

TEST(pcap_capture_time_zero_fraction) {
    TempFile f(one_packet_file(kMagicMicro, 42, 0));
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(p.capture_time, static_cast<Timestamp>(42000000000LL));

    // A seconds field past 2^31 must not be sign extended or overflow.
    TempFile big(one_packet_file(kMagicMicro, 4000000000u, 999999));
    PcapReader r2;
    CHECK_EQ(ec(r2.open(big.path())), ec(PcapError::Ok));
    CHECK_EQ(ec(r2.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(p.capture_time,
             static_cast<Timestamp>(4000000000LL) * 1000000000 + 999999000);
}

TEST(pcap_swapped_file_matches_native) {
    const Bytes native_file = one_packet_file(kMagicMicro, 1700000000, 654321);
    const Bytes swapped_file =
        one_packet_file(kMagicMicroSwapped, 1700000000, 654321);
    TempFile a(native_file);
    TempFile b(swapped_file);

    PcapReader r1;
    PcapReader r2;
    CHECK_EQ(ec(r1.open(a.path())), ec(PcapError::Ok));
    CHECK_EQ(ec(r2.open(b.path())), ec(PcapError::Ok));
    PcapPacket p1;
    PcapPacket p2;
    CHECK_EQ(ec(r1.next_packet(p1)), ec(PcapError::Ok));
    CHECK_EQ(ec(r2.next_packet(p2)), ec(PcapError::Ok));
    CHECK_EQ(p1.capture_time, p2.capture_time);
    CHECK_EQ(p1.wire_length, p2.wire_length);
    CHECK_EQ(p1.payload.size, p2.payload.size);
    for (std::size_t i = 0; i < p1.payload.size; ++i) {
        CHECK_EQ(p1.payload.data[i], p2.payload.data[i]);
    }
}

TEST(pcap_end_of_file_after_last_packet) {
    FrameSpec spec;
    spec.payload = payload_of(12);
    Bytes file = global_header(kMagicMicro, 1);
    append_record(file, kMagicMicro, 1, 0, build_frame(spec));
    append_record(file, kMagicMicro, 2, 0, build_frame(spec));
    TempFile f(file);

    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::EndOfFile));
    CHECK_EQ(r.packets_read(), static_cast<std::uint64_t>(2));
    CHECK_EQ(r.packets_skipped(), static_cast<std::uint64_t>(0));
}

TEST(pcap_non_udp_packets_skipped_never_returned) {
    FrameSpec udp;
    udp.payload = payload_of(12);
    FrameSpec tcp;
    tcp.payload = payload_of(12);
    tcp.protocol = 6;
    FrameSpec arp;
    arp.payload = payload_of(12);
    arp.ethertype = 0x0806;

    Bytes file = global_header(kMagicMicro, 1);
    append_record(file, kMagicMicro, 1, 0, build_frame(tcp));
    append_record(file, kMagicMicro, 2, 0, build_frame(arp));
    append_record(file, kMagicMicro, 3, 0, build_frame(udp));
    TempFile f(file);

    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    PcapError e = r.next_packet(p);
    CHECK_EQ(ec(e), ec(PcapError::Ok));
    CHECK_EQ(p.capture_time, static_cast<Timestamp>(3000000000LL));
    CHECK_EQ(r.packets_skipped(), static_cast<std::uint64_t>(2));
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::EndOfFile));
    CHECK_EQ(r.packets_read(), static_cast<std::uint64_t>(1));
}

TEST(pcap_wire_length_is_original_length) {
    FrameSpec spec;
    spec.payload = payload_of(12);
    Bytes file = global_header(kMagicMicro, 1);
    append_record(file, kMagicMicro, 1, 0, build_frame(spec), 9000);
    TempFile f(file);
    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(p.wire_length, static_cast<std::size_t>(9000));
}

TEST(pcap_payload_buffer_is_reused_across_calls) {
    FrameSpec small;
    small.payload = payload_of(12);
    FrameSpec big;
    big.payload = payload_of(600);
    Bytes file = global_header(kMagicMicro, 1);
    append_record(file, kMagicMicro, 1, 0, build_frame(small));
    append_record(file, kMagicMicro, 2, 0, build_frame(big));
    append_record(file, kMagicMicro, 3, 0, build_frame(small));
    TempFile f(file);

    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(p.payload.size, static_cast<std::size_t>(12));
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(p.payload.size, static_cast<std::size_t>(600));
    CHECK_EQ(p.payload.data[599], static_cast<std::uint8_t>(0xA0 + 599));
    // Shrinking back must not hand out stale bytes beyond the new size.
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(p.payload.size, static_cast<std::size_t>(12));
}


TEST(pcap_close_then_reopen_resets_counters) {
    PcapReader never_opened;
    PcapPacket unused;
    CHECK_EQ(ec(never_opened.next_packet(unused)), ec(PcapError::CannotOpen));

    FrameSpec spec;
    spec.payload = payload_of(12);
    Bytes file = global_header(kMagicNano, 1);
    append_record(file, kMagicNano, 1, 5, build_frame(spec));
    TempFile f(file);

    PcapReader r;
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    PcapPacket p;
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::Ok));
    CHECK_EQ(r.packets_read(), static_cast<std::uint64_t>(1));
    CHECK_EQ(ec(r.open(f.path())), ec(PcapError::Ok));
    CHECK_EQ(r.packets_read(), static_cast<std::uint64_t>(0));
    r.close();
    CHECK_EQ(ec(r.next_packet(p)), ec(PcapError::CannotOpen));
}

TEST(extract_plain_ethernet_ipv4_udp) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(extract_udp_payload(view(frame), 1, out));
    CHECK_EQ(out.size, static_cast<std::size_t>(20));
    CHECK_EQ(out.data[0], static_cast<std::uint8_t>(0xA0));
    // 14 Ethernet + 20 IPv4 + 8 UDP
    CHECK_EQ(static_cast<std::size_t>(out.data - frame.data()),
             static_cast<std::size_t>(42));
}

TEST(extract_vlan_tagged_frame) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    spec.vlan = true;
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(extract_udp_payload(view(frame), 1, out));
    CHECK_EQ(out.size, static_cast<std::size_t>(20));
    // The 4-byte 802.1Q tag pushes the payload out to offset 46.
    CHECK_EQ(static_cast<std::size_t>(out.data - frame.data()),
             static_cast<std::size_t>(46));
}

TEST(extract_raw_ipv4_link_type) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    spec.ethernet = false;
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(extract_udp_payload(view(frame), 101, out));
    CHECK_EQ(out.size, static_cast<std::size_t>(20));
    CHECK_EQ(static_cast<std::size_t>(out.data - frame.data()),
             static_cast<std::size_t>(28));

    ByteView out228;
    CHECK(extract_udp_payload(view(frame), 228, out228));
    CHECK_EQ(out228.size, static_cast<std::size_t>(20));

    // A link type the reader does not understand is not guessed at.
    CHECK(!extract_udp_payload(view(frame), 113, out));
}

TEST(extract_rejects_non_ipv4_ethertype) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    spec.ethertype = 0x86dd;  // IPv6
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(!extract_udp_payload(view(frame), 1, out));
}

TEST(extract_rejects_tcp) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    spec.protocol = 6;
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(!extract_udp_payload(view(frame), 1, out));
}

TEST(extract_rejects_more_fragments_bit) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    spec.flags_frag = 0x2000;  // MF set, offset 0
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(!extract_udp_payload(view(frame), 1, out));
}

TEST(extract_rejects_nonzero_fragment_offset) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    spec.flags_frag = 0x00b9;  // a later fragment
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(!extract_udp_payload(view(frame), 1, out));
}

TEST(extract_allows_dont_fragment_bit) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    spec.flags_frag = 0x4000;  // DF, which is not fragmentation
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(extract_udp_payload(view(frame), 1, out));
    CHECK_EQ(out.size, static_cast<std::size_t>(20));
}

TEST(extract_handles_ipv4_options) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    spec.ihl = 24;  // IHL 6, so four option bytes
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(extract_udp_payload(view(frame), 1, out));
    CHECK_EQ(out.size, static_cast<std::size_t>(20));
    CHECK_EQ(static_cast<std::size_t>(out.data - frame.data()),
             static_cast<std::size_t>(46));
    CHECK_EQ(out.data[0], static_cast<std::uint8_t>(0xA0));
}

TEST(extract_rejects_bad_version_or_ihl) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    Bytes frame = build_frame(spec);
    frame[14] = 0x44;  // version 4, IHL 4, which is below the 20-byte minimum
    ByteView out;
    CHECK(!extract_udp_payload(view(frame), 1, out));

    spec.ip_version = 6;
    const Bytes wrong_version = build_frame(spec);
    CHECK(!extract_udp_payload(view(wrong_version), 1, out));
}

TEST(extract_clamps_oversized_udp_length) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    // A snaplen cut leaves the on-wire UDP length claiming 1472 bytes while
    // only 20 are present.
    spec.udp_length_override = 1480;
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(extract_udp_payload(view(frame), 1, out));
    CHECK_EQ(out.size, static_cast<std::size_t>(20));
    CHECK_EQ(static_cast<std::size_t>(out.data + out.size - frame.data()),
             frame.size());
}

TEST(extract_clamps_when_frame_itself_is_cut_short) {
    FrameSpec spec;
    spec.payload = payload_of(200);
    spec.truncate_to = 60;  // 42 bytes of headers plus 18 payload bytes
    const Bytes frame = build_frame(spec);
    ByteView out;
    CHECK(extract_udp_payload(view(frame), 1, out));
    CHECK_EQ(out.size, static_cast<std::size_t>(18));
}

TEST(extract_checks_the_udp_length_field) {
    FrameSpec bad;
    bad.payload = payload_of(20);
    bad.udp_length_override = 4;  // shorter than the 8-byte UDP header
    const Bytes bad_frame = build_frame(bad);
    ByteView out;
    CHECK(!extract_udp_payload(view(bad_frame), 1, out));

    // A length of exactly 8 is a legal empty datagram.
    const Bytes empty_frame = build_frame(FrameSpec{});
    CHECK(extract_udp_payload(view(empty_frame), 1, out));
    CHECK_EQ(out.size, static_cast<std::size_t>(0));
}

TEST(extract_rejects_frames_too_short_for_headers) {
    FrameSpec spec;
    spec.payload = payload_of(20);
    const Bytes frame = build_frame(spec);
    ByteView out;
    for (std::size_t n : {std::size_t(0), std::size_t(13), std::size_t(20),
                          std::size_t(41)}) {
        CHECK(!extract_udp_payload(ByteView{frame.data(), n}, 1, out));
    }
    CHECK(!extract_udp_payload(ByteView{nullptr, 100}, 1, out));

    FrameSpec tagged;
    tagged.payload = payload_of(20);
    tagged.vlan = true;
    const Bytes tagged_frame = build_frame(tagged);
    // 16 bytes is enough for the tag but not for the EtherType behind it.
    CHECK(!extract_udp_payload(ByteView{tagged_frame.data(), 16}, 1, out));
}



TEST(pcap_reads_tiny_capture_end_to_end) {
    const std::string path = tiny_pcap_path();
    if (path.empty()) {
        ::iexfh_test::report_failure(__FILE__, __LINE__,
                                     "data/tiny.pcap is missing; run "
                                     "tools/make_pcap.py to generate it");
        return;
    }

    PcapReader r;
    CHECK_EQ(ec(r.open(path)), ec(PcapError::Ok));
    CHECK_EQ(r.link_type(), static_cast<std::uint32_t>(1));
    CHECK_EQ(r.nanosecond_resolution(), false);

    PcapPacket p;
    std::uint64_t count = 0;
    Timestamp previous = 0;
    for (;;) {
        const PcapError e = r.next_packet(p);
        if (e == PcapError::EndOfFile) break;
        CHECK_EQ(ec(e), ec(PcapError::Ok));
        // Every payload is one IEX-TP segment, so it holds at least a header.
        CHECK(p.payload.size >= 40);
        CHECK(p.payload.data != nullptr);
        CHECK_EQ(p.payload.data[0], static_cast<std::uint8_t>(1));  // version
        CHECK(p.capture_time > previous);
        previous = p.capture_time;
        ++count;
    }
    // 67 segments, matching total_packets in data/tiny.json.
    CHECK_EQ(count, static_cast<std::uint64_t>(67));
    CHECK_EQ(r.packets_read(), static_cast<std::uint64_t>(67));
    CHECK_EQ(r.packets_skipped(), static_cast<std::uint64_t>(0));
}
