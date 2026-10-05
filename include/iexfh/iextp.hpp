// IEX-TP: the transport that carries DEEP. Each UDP payload is one segment: a
// 40-byte header followed by `message_count` messages, each of which is a
// 2-byte little-endian length followed by that many bytes of body.
#ifndef IEXFH_IEXTP_HPP
#define IEXFH_IEXTP_HPP

#include "iexfh/types.hpp"
#include <functional>

namespace iexfh {

constexpr std::size_t kIexTpHeaderSize = 40;

struct IexTpHeader {
    std::uint8_t version = 0;
    std::uint16_t protocol_id = 0;
    std::uint32_t channel_id = 0;
    std::uint32_t session_id = 0;
    std::uint16_t payload_length = 0;
    std::uint16_t message_count = 0;
    std::int64_t stream_offset = 0;
    std::int64_t first_sequence_number = 0;
    Timestamp send_time = 0;
};

enum class SegmentError : std::uint8_t {
    Ok = 0,
    ShortHeader,       // fewer than 40 bytes
    PayloadTruncated,  // header claims more payload than the buffer holds
    MessageTruncated,  // a message length runs past the end of the payload
    CountMismatch,     // ran out of payload before message_count messages
};

struct SegmentResult {
    SegmentError error = SegmentError::Ok;
    IexTpHeader header;
    std::uint16_t messages_delivered = 0;
    bool ok() const { return error == SegmentError::Ok; }
};

// Parse just the header. Does not touch the payload.
SegmentError parse_iextp_header(ByteView segment, IexTpHeader& out);

// Walk a whole segment, handing each message body to `sink` in wire order.
// A heartbeat (message_count == 0) is a valid segment with no messages.
// On a truncation error the messages decoded before the bad one have already
// been delivered, and `messages_delivered` says how many.
SegmentResult for_each_message(ByteView segment,
                               const std::function<void(ByteView)>& sink);

// Gap and duplicate detection over a single channel's sequence numbers.
class SequenceTracker {
public:
    // Returns the number of messages skipped (0 when in order or duplicate).
    std::int64_t observe(std::int64_t first_sequence_number,
                         std::uint16_t message_count);

    std::int64_t expected_next() const { return expected_; }
    std::int64_t total_gaps() const { return gaps_; }
    std::int64_t total_messages_lost() const { return lost_; }
    std::int64_t total_duplicates() const { return duplicates_; }

private:
    std::int64_t expected_ = -1;   // -1 until the first segment is seen
    std::int64_t gaps_ = 0;
    std::int64_t lost_ = 0;
    std::int64_t duplicates_ = 0;
};

} // namespace iexfh

#endif
