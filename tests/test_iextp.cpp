#include "iexfh/iextp.hpp"
#include "framework.hpp"

#include <cstdint>
#include <cstring>
#include <vector>

using namespace iexfh;

namespace {

using Bytes = std::vector<std::uint8_t>;

void put_u8(Bytes& b, std::uint8_t v) { b.push_back(v); }

void put_u16(Bytes& b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v & 0xFF));
    b.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
}

void put_u32(Bytes& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) {
        b.push_back(static_cast<std::uint8_t>((v >> (8 * i)) & 0xFF));
    }
}

void put_i64(Bytes& b, std::int64_t v) {
    std::uint64_t bits = 0;
    std::memcpy(&bits, &v, sizeof(bits));
    for (int i = 0; i < 8; ++i) {
        b.push_back(static_cast<std::uint8_t>((bits >> (8 * i)) & 0xFF));
    }
}

// The 40-byte IEX-TP segment header, written in wire order.
Bytes header(std::uint16_t payload_length, std::uint16_t message_count,
             std::int64_t stream_offset = 0, std::int64_t first_seq = 1,
             std::int64_t send_time = 0, std::uint32_t channel = 1,
             std::uint32_t session = 0x11223344u,
             std::uint16_t protocol = 0x8004) {
    Bytes b;
    put_u8(b, 1);            // offset 0: version
    put_u8(b, 0);            // offset 1: reserved
    put_u16(b, protocol);    // offset 2
    put_u32(b, channel);     // offset 4
    put_u32(b, session);     // offset 8
    put_u16(b, payload_length);  // offset 12
    put_u16(b, message_count);   // offset 14
    put_i64(b, stream_offset);   // offset 16
    put_i64(b, first_seq);       // offset 24
    put_i64(b, send_time);       // offset 32
    return b;
}

// A length-prefixed message block carrying `len` filler bytes, first byte `tag`.
void put_block(Bytes& b, std::uint16_t len, std::uint8_t tag) {
    put_u16(b, len);
    for (std::uint16_t i = 0; i < len; ++i) {
        put_u8(b, i == 0 ? tag : static_cast<std::uint8_t>(0xAA));
    }
}

ByteView view(const Bytes& b) { return ByteView{b.data(), b.size()}; }

int enum_num(SegmentError e) { return static_cast<int>(e); }

struct Collector {
    std::vector<std::size_t> sizes;
    std::vector<std::uint8_t> first_bytes;

    std::function<void(ByteView)> sink() {
        return [this](ByteView v) {
            sizes.push_back(v.size);
            first_bytes.push_back(v.size ? v.data[0] : 0);
        };
    }
};

} // namespace

TEST(header_parses_every_field) {
    Bytes b = header(0, 0, 777LL, 4242LL, 1609459200000000000LL, 7, 0xDEADBEEFu,
                     0x8004);
    CHECK_EQ(b.size(), kIexTpHeaderSize);

    IexTpHeader h;
    CHECK_EQ(enum_num(parse_iextp_header(view(b), h)), enum_num(SegmentError::Ok));
    CHECK_EQ(h.version, static_cast<std::uint8_t>(1));
    CHECK_EQ(h.protocol_id, static_cast<std::uint16_t>(0x8004));
    CHECK_EQ(h.channel_id, static_cast<std::uint32_t>(7));
    CHECK_EQ(h.session_id, static_cast<std::uint32_t>(0xDEADBEEFu));
    CHECK_EQ(h.payload_length, static_cast<std::uint16_t>(0));
    CHECK_EQ(h.message_count, static_cast<std::uint16_t>(0));
    CHECK_EQ(h.stream_offset, static_cast<std::int64_t>(777));
    CHECK_EQ(h.first_sequence_number, static_cast<std::int64_t>(4242));
    CHECK_EQ(h.send_time, static_cast<Timestamp>(1609459200000000000LL));
}

TEST(header_fields_are_little_endian) {
    Bytes b = header(0x0102, 0x0304, 0, 1, 0, 0x05060708u, 0x090A0B0Cu, 0x0D0E);
    IexTpHeader h;
    parse_iextp_header(view(b), h);
    CHECK_EQ(h.protocol_id, static_cast<std::uint16_t>(0x0D0E));
    CHECK_EQ(h.channel_id, static_cast<std::uint32_t>(0x05060708u));
    CHECK_EQ(h.session_id, static_cast<std::uint32_t>(0x090A0B0Cu));
    CHECK_EQ(h.payload_length, static_cast<std::uint16_t>(0x0102));
    CHECK_EQ(h.message_count, static_cast<std::uint16_t>(0x0304));
    CHECK_EQ(b[2], static_cast<std::uint8_t>(0x0E));
    CHECK_EQ(b[3], static_cast<std::uint8_t>(0x0D));
}

TEST(header_round_trips_a_negative_stream_offset) {
    Bytes b = header(0, 0, -1LL, -98765LL, -1LL);
    IexTpHeader h;
    CHECK_EQ(enum_num(parse_iextp_header(view(b), h)), enum_num(SegmentError::Ok));
    CHECK_EQ(h.stream_offset, static_cast<std::int64_t>(-1));
    CHECK_EQ(h.first_sequence_number, static_cast<std::int64_t>(-98765));
    CHECK_EQ(h.send_time, static_cast<Timestamp>(-1));
}

TEST(header_of_thirty_nine_bytes_is_short) {
    Bytes b = header(0, 0);
    b.pop_back();
    CHECK_EQ(b.size(), static_cast<std::size_t>(39));
    IexTpHeader h;
    CHECK_EQ(enum_num(parse_iextp_header(view(b), h)),
             enum_num(SegmentError::ShortHeader));
}

TEST(header_of_zero_bytes_is_short) {
    IexTpHeader h;
    CHECK_EQ(enum_num(parse_iextp_header(ByteView{nullptr, 0}, h)),
             enum_num(SegmentError::ShortHeader));
}

TEST(header_parse_ignores_the_payload_entirely) {
    // payload_length claims 500 bytes that are not there; the header still parses.
    Bytes b = header(500, 3);
    IexTpHeader h;
    CHECK_EQ(enum_num(parse_iextp_header(view(b), h)), enum_num(SegmentError::Ok));
    CHECK_EQ(h.payload_length, static_cast<std::uint16_t>(500));
    CHECK_EQ(h.message_count, static_cast<std::uint16_t>(3));
}

TEST(walk_a_single_message_segment) {
    Bytes b = header(12, 1);
    put_block(b, 10, 'S');
    CHECK_EQ(b.size(), static_cast<std::size_t>(52));

    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(1));
    CHECK_EQ(c.sizes.size(), static_cast<std::size_t>(1));
    CHECK_EQ(c.sizes[0], static_cast<std::size_t>(10));
    CHECK_EQ(c.first_bytes[0], static_cast<std::uint8_t>('S'));
    CHECK_EQ(r.header.message_count, static_cast<std::uint16_t>(1));
}

TEST(walk_three_messages_of_different_lengths) {
    Bytes b = header(static_cast<std::uint16_t>(2 + 10 + 2 + 30 + 2 + 38), 3);
    put_block(b, 10, 'S');
    put_block(b, 30, '8');
    put_block(b, 38, 'T');

    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(3));
    CHECK_EQ(c.sizes[0], static_cast<std::size_t>(10));
    CHECK_EQ(c.sizes[1], static_cast<std::size_t>(30));
    CHECK_EQ(c.sizes[2], static_cast<std::size_t>(38));
    CHECK_EQ(c.first_bytes[0], static_cast<std::uint8_t>('S'));
    CHECK_EQ(c.first_bytes[1], static_cast<std::uint8_t>('8'));
    CHECK_EQ(c.first_bytes[2], static_cast<std::uint8_t>('T'));
}

TEST(walk_delivers_bodies_without_the_length_prefix) {
    Bytes b = header(6, 1);
    put_block(b, 4, 'Q');

    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(c.sizes[0], static_cast<std::size_t>(4));
    CHECK_EQ(c.first_bytes[0], static_cast<std::uint8_t>('Q'));
}

TEST(walk_a_heartbeat_is_ok_with_no_messages) {
    Bytes b = header(0, 0);
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(0));
    CHECK_EQ(c.sizes.size(), static_cast<std::size_t>(0));
}

TEST(walk_a_heartbeat_with_padding_is_still_ok) {
    Bytes b = header(4, 0);
    for (int i = 0; i < 4; ++i) put_u8(b, 0);
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(0));
}

TEST(walk_a_thirty_nine_byte_segment_is_short_header) {
    Bytes b = header(0, 0);
    b.pop_back();
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::ShortHeader));
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(0));
}

TEST(walk_payload_length_past_the_end_of_the_buffer) {
    Bytes b = header(100, 1);
    put_block(b, 10, 'S');
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::PayloadTruncated));
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(0));
    CHECK_EQ(c.sizes.size(), static_cast<std::size_t>(0));
}

TEST(walk_payload_length_one_byte_past_the_end) {
    Bytes b = header(13, 1);
    put_block(b, 10, 'S');
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::PayloadTruncated));
}

TEST(walk_payload_length_shorter_than_the_buffer_is_fine) {
    // The buffer may be a whole UDP datagram with the segment inside it.
    Bytes b = header(12, 1);
    put_block(b, 10, 'S');
    for (int i = 0; i < 64; ++i) put_u8(b, 0xEE);
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(1));
}

TEST(walk_a_message_length_running_one_byte_past_the_payload) {
    Bytes b = header(12, 1);
    put_u16(b, 11);  // claims 11 body bytes but only 10 are inside the payload
    for (int i = 0; i < 10; ++i) put_u8(b, 0x5A);
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::MessageTruncated));
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(0));
}

TEST(walk_keeps_messages_delivered_before_a_truncation) {
    Bytes b = header(static_cast<std::uint16_t>(2 + 10 + 2 + 5), 3);
    put_block(b, 10, 'S');
    put_u16(b, 40);  // overruns
    for (int i = 0; i < 5; ++i) put_u8(b, 0x5A);
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::MessageTruncated));
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(1));
    CHECK_EQ(c.sizes.size(), static_cast<std::size_t>(1));
    CHECK_EQ(c.first_bytes[0], static_cast<std::uint8_t>('S'));
}

TEST(walk_a_single_trailing_byte_cannot_hold_a_length_prefix) {
    Bytes b = header(13, 2);
    put_block(b, 10, 'S');
    put_u8(b, 0x02);  // half a length prefix
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::MessageTruncated));
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(1));
}

TEST(walk_message_count_higher_than_the_messages_present) {
    Bytes b = header(12, 2);
    put_block(b, 10, 'S');
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::CountMismatch));
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(1));
}

TEST(walk_message_count_one_with_an_empty_payload_is_count_mismatch) {
    Bytes b = header(0, 1);
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::CountMismatch));
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(0));
}

TEST(walk_trailing_bytes_after_the_last_message_are_not_an_error) {
    // Padding at the end of a segment is legal, so only a short payload is a
    // problem, never a long one.
    Bytes b = header(static_cast<std::uint16_t>(2 + 10 + 6), 1);
    put_block(b, 10, 'S');
    for (int i = 0; i < 6; ++i) put_u8(b, 0x00);
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(1));
    CHECK_EQ(c.sizes.size(), static_cast<std::size_t>(1));
}

TEST(walk_stops_after_message_count_even_with_more_messages_present) {
    Bytes b = header(static_cast<std::uint16_t>(2 + 10 + 2 + 10), 1);
    put_block(b, 10, 'S');
    put_block(b, 10, 'E');
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(1));
    CHECK_EQ(c.first_bytes[0], static_cast<std::uint8_t>('S'));
}

TEST(walk_delivers_a_zero_length_message_to_the_sink) {
    // A zero-length block is well formed at the transport layer; rejecting an
    // empty body is the DEEP decoder's job (it returns EmptyMessage).
    Bytes b = header(2, 1);
    put_u16(b, 0);
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(1));
    CHECK_EQ(c.sizes.size(), static_cast<std::size_t>(1));
    CHECK_EQ(c.sizes[0], static_cast<std::size_t>(0));
}

TEST(walk_a_zero_length_message_between_two_real_ones) {
    Bytes b = header(static_cast<std::uint16_t>(2 + 10 + 2 + 2 + 10), 3);
    put_block(b, 10, 'S');
    put_u16(b, 0);
    put_block(b, 10, 'E');
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.messages_delivered, static_cast<std::uint16_t>(3));
    CHECK_EQ(c.sizes[1], static_cast<std::size_t>(0));
    CHECK_EQ(c.first_bytes[2], static_cast<std::uint8_t>('E'));
}

TEST(walk_exposes_the_parsed_header_on_success) {
    Bytes b = header(12, 1, 4096LL, 900LL, 123LL, 2, 0xABCDEF01u);
    put_block(b, 10, 'S');
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(r.header.channel_id, static_cast<std::uint32_t>(2));
    CHECK_EQ(r.header.session_id, static_cast<std::uint32_t>(0xABCDEF01u));
    CHECK_EQ(r.header.stream_offset, static_cast<std::int64_t>(4096));
    CHECK_EQ(r.header.first_sequence_number, static_cast<std::int64_t>(900));
    CHECK_EQ(r.header.send_time, static_cast<Timestamp>(123));
}

TEST(walk_exposes_the_parsed_header_on_a_truncated_payload) {
    Bytes b = header(900, 4, -16LL, 55LL);
    SegmentResult r = for_each_message(view(b), [](ByteView) {});
    CHECK_EQ(enum_num(r.error), enum_num(SegmentError::PayloadTruncated));
    CHECK_EQ(r.header.stream_offset, static_cast<std::int64_t>(-16));
    CHECK_EQ(r.header.first_sequence_number, static_cast<std::int64_t>(55));
}

TEST(walk_a_maximum_length_message) {
    const std::uint16_t body = 1000;
    Bytes b = header(static_cast<std::uint16_t>(2 + body), 1);
    put_block(b, body, 'A');
    Collector c;
    SegmentResult r = for_each_message(view(b), c.sink());
    CHECK(r.ok());
    CHECK_EQ(c.sizes[0], static_cast<std::size_t>(body));
}

TEST(sequence_tracker_adopts_the_first_segment_as_a_baseline) {
    SequenceTracker t;
    CHECK_EQ(t.observe(5000, 3), static_cast<std::int64_t>(0));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(5003));
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_messages_lost(), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(0));
}

TEST(sequence_tracker_follows_an_in_order_run) {
    SequenceTracker t;
    t.observe(1, 2);
    CHECK_EQ(t.observe(3, 5), static_cast<std::int64_t>(0));
    CHECK_EQ(t.observe(8, 1), static_cast<std::int64_t>(0));
    CHECK_EQ(t.observe(9, 10), static_cast<std::int64_t>(0));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(19));
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(0));
}

TEST(sequence_tracker_reports_a_single_gap) {
    SequenceTracker t;
    t.observe(1, 2);  // expected 3
    CHECK_EQ(t.observe(10, 1), static_cast<std::int64_t>(7));
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(1));
    CHECK_EQ(t.total_messages_lost(), static_cast<std::int64_t>(7));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(11));
}

TEST(sequence_tracker_reports_a_gap_of_one_message) {
    SequenceTracker t;
    t.observe(100, 1);  // expected 101
    CHECK_EQ(t.observe(102, 1), static_cast<std::int64_t>(1));
    CHECK_EQ(t.total_messages_lost(), static_cast<std::int64_t>(1));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(103));
}

TEST(sequence_tracker_accumulates_two_separate_gaps) {
    SequenceTracker t;
    t.observe(1, 1);              // expected 2
    t.observe(5, 1);              // lost 3, expected 6
    t.observe(20, 2);             // lost 14, expected 22
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(2));
    CHECK_EQ(t.total_messages_lost(), static_cast<std::int64_t>(17));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(22));
}

TEST(sequence_tracker_counts_an_exact_duplicate) {
    SequenceTracker t;
    t.observe(10, 5);  // expected 15
    CHECK_EQ(t.observe(10, 5), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(1));
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(0));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(15));
}

TEST(sequence_tracker_does_not_rewind_on_a_fully_contained_resend) {
    SequenceTracker t;
    t.observe(10, 10);  // expected 20
    CHECK_EQ(t.observe(12, 3), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(1));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(20));
}

TEST(sequence_tracker_advances_on_a_partially_overlapping_resend) {
    SequenceTracker t;
    t.observe(10, 10);  // expected 20
    CHECK_EQ(t.observe(18, 6), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(1));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(24));
}

TEST(sequence_tracker_treats_a_heartbeat_at_expected_as_in_order) {
    SequenceTracker t;
    t.observe(1, 4);  // expected 5
    CHECK_EQ(t.observe(5, 0), static_cast<std::int64_t>(0));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(5));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(0));
}

TEST(sequence_tracker_heartbeats_interleaved_with_data) {
    SequenceTracker t;
    t.observe(1, 2);   // expected 3
    t.observe(3, 0);   // heartbeat
    t.observe(3, 2);   // expected 5
    t.observe(5, 0);   // heartbeat
    t.observe(5, 1);   // expected 6
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(6));
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(0));
    CHECK_EQ(t.total_messages_lost(), static_cast<std::int64_t>(0));
}

TEST(sequence_tracker_heartbeat_ahead_of_expected_is_a_gap) {
    SequenceTracker t;
    t.observe(1, 2);  // expected 3
    CHECK_EQ(t.observe(9, 0), static_cast<std::int64_t>(6));
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(1));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(9));
}

TEST(sequence_tracker_first_segment_may_be_a_heartbeat) {
    SequenceTracker t;
    CHECK_EQ(t.observe(42, 0), static_cast<std::int64_t>(0));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(42));
    CHECK_EQ(t.observe(42, 3), static_cast<std::int64_t>(0));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(45));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(0));
}

TEST(sequence_tracker_counters_after_a_mixed_sequence) {
    SequenceTracker t;
    t.observe(1, 5);    // baseline, expected 6
    t.observe(6, 4);    // in order, expected 10
    t.observe(15, 2);   // gap of 5, expected 17
    t.observe(15, 2);   // exact duplicate
    t.observe(17, 0);   // heartbeat at expected
    t.observe(16, 4);   // overlapping resend, expected 20
    t.observe(25, 1);   // gap of 5, expected 26
    CHECK_EQ(t.total_gaps(), static_cast<std::int64_t>(2));
    CHECK_EQ(t.total_messages_lost(), static_cast<std::int64_t>(10));
    CHECK_EQ(t.total_duplicates(), static_cast<std::int64_t>(2));
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(26));
}

TEST(sequence_tracker_starts_with_expected_next_negative) {
    SequenceTracker t;
    CHECK(t.expected_next() < 0);
}

TEST(sequence_tracker_handles_a_large_sequence_number) {
    SequenceTracker t;
    t.observe(4000000000LL, 1);
    CHECK_EQ(t.expected_next(), static_cast<std::int64_t>(4000000001LL));
    CHECK_EQ(t.observe(4000000003LL, 1), static_cast<std::int64_t>(2));
    CHECK_EQ(t.total_messages_lost(), static_cast<std::int64_t>(2));
}
