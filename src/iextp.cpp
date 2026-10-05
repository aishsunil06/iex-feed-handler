#include "iexfh/iextp.hpp"

namespace iexfh {
namespace {

// Same rule as the DEEP decoder: assemble from bytes, never cast the packet
// pointer to a wider type, because a segment is an unaligned slice of a capture.
std::uint16_t rd_u16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[0]) |
                                      (static_cast<std::uint16_t>(p[1]) << 8));
}

std::uint32_t rd_u32(const std::uint8_t* p) {
    std::uint32_t v = 0;
    for (int i = 3; i >= 0; --i) {
        v = (v << 8) | static_cast<std::uint32_t>(p[i]);
    }
    return v;
}

std::int64_t rd_i64(const std::uint8_t* p) {
    std::uint64_t bits = 0;
    for (int i = 7; i >= 0; --i) {
        bits = (bits << 8) | static_cast<std::uint64_t>(p[i]);
    }
    std::int64_t out = 0;
    std::memcpy(&out, &bits, sizeof(out));
    return out;
}

} // namespace

SegmentError parse_iextp_header(ByteView segment, IexTpHeader& out) {
    if (segment.size < kIexTpHeaderSize) {
        return SegmentError::ShortHeader;
    }
    const std::uint8_t* p = segment.data;
    out.version                = p[0];
    // p[1] is reserved.
    out.protocol_id            = rd_u16(p + 2);
    out.channel_id             = rd_u32(p + 4);
    out.session_id             = rd_u32(p + 8);
    out.payload_length         = rd_u16(p + 12);
    out.message_count          = rd_u16(p + 14);
    out.stream_offset          = rd_i64(p + 16);
    out.first_sequence_number  = rd_i64(p + 24);
    out.send_time              = rd_i64(p + 32);
    return SegmentError::Ok;
}

SegmentResult for_each_message(ByteView segment,
                               const std::function<void(ByteView)>& sink) {
    SegmentResult result;

    result.error = parse_iextp_header(segment, result.header);
    if (result.error != SegmentError::Ok) {
        return result;
    }

    const std::size_t payload_len = result.header.payload_length;
    if (kIexTpHeaderSize + payload_len > segment.size) {
        result.error = SegmentError::PayloadTruncated;
        return result;
    }

    const std::uint8_t* payload = segment.data + kIexTpHeaderSize;
    std::size_t pos = 0;

    while (result.messages_delivered < result.header.message_count) {
        if (pos + 2 > payload_len) {
            // Out of payload. A clean end means the header promised more
            // messages than it carried; a stray odd byte means the length
            // prefix itself was cut off mid-flight.
            result.error = (pos == payload_len) ? SegmentError::CountMismatch
                                                : SegmentError::MessageTruncated;
            return result;
        }
        const std::size_t len = rd_u16(payload + pos);
        if (pos + 2 + len > payload_len) {
            // Everything handed to the sink before this point stays delivered;
            // messages_delivered tells the caller how far it got.
            result.error = SegmentError::MessageTruncated;
            return result;
        }
        // A zero-length block is well formed as far as the transport is
        // concerned, so deliver it. Deciding that an empty body is not a valid
        // message is the DEEP layer's job, where it becomes EmptyMessage.
        sink(ByteView{payload + pos + 2, len});
        pos += 2 + len;
        ++result.messages_delivered;
    }

    // Leftover payload bytes after the last message are not an error. IEX pads
    // a segment to a convenient size, and a future revision could add a trailer,
    // so only a short payload is a problem, never a long one.
    return result;
}

std::int64_t SequenceTracker::observe(std::int64_t first_sequence_number,
                                      std::uint16_t message_count) {
    const std::int64_t count = static_cast<std::int64_t>(message_count);

    if (expected_ < 0) {
        // Nothing to compare against on the first segment seen, whatever its
        // sequence number is. Adopt it as the baseline rather than reporting a
        // gap from zero. A heartbeat baseline (count 0) leaves expected_ at
        // first_sequence_number, which is exactly the next number we want.
        expected_ = first_sequence_number + count;
        return 0;
    }

    if (first_sequence_number == expected_) {
        // In order. A heartbeat lands here with count 0 and moves nothing.
        expected_ += count;
        return 0;
    }

    if (first_sequence_number > expected_) {
        const std::int64_t skipped = first_sequence_number - expected_;
        ++gaps_;
        lost_ += skipped;
        expected_ = first_sequence_number + count;
        return skipped;
    }

    // Behind expected_: either an exact duplicate or a resend after a recovery
    // request. Only move expected_ forward if the resend reaches past what we
    // have already seen, so a fully contained replay cannot rewind the stream.
    ++duplicates_;
    if (first_sequence_number + count > expected_) {
        expected_ = first_sequence_number + count;
    }
    return 0;
}

} // namespace iexfh
