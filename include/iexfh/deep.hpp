// DEEP message decoding. DEEP is the IEX depth-of-book feed: every price level
// change on either side, plus trades, plus the session bookkeeping messages.
#ifndef IEXFH_DEEP_HPP
#define IEXFH_DEEP_HPP

#include "iexfh/types.hpp"

namespace iexfh {

enum class DeepMessageType : std::uint8_t {
    Unknown = 0,
    SystemEvent,        // 'S'
    SecurityDirectory,  // 'D'
    TradingStatus,      // 'H'
    OperationalHalt,    // 'O'
    ShortSalePriceTest, // 'P'
    SecurityEvent,      // 'E'
    PriceLevelUpdate,   // '8' buy side, '5' sell side
    TradeReport,        // 'T'
    OfficialPrice,      // 'X'
    TradeBreak,         // 'B'
    AuctionInformation, // 'A'
};

// One decoded DEEP message. A tagged struct rather than a variant so the hot
// path stays a plain switch with no heap and no dynamic dispatch.
struct DeepMessage {
    DeepMessageType type = DeepMessageType::Unknown;
    Timestamp timestamp = 0;
    Symbol symbol;

    // PriceLevelUpdate
    Side side = Side::Buy;
    std::uint32_t size = 0;      // aggregate shares resting at `price`, 0 removes the level
    Price price = 0;
    bool event_processed = false; // event flags bit 0: order book is in a valid state

    // TradeReport / OfficialPrice / TradeBreak reuse `size` and `price`.
    std::int64_t trade_id = 0;

    // SystemEvent / TradingStatus / SecurityEvent carry a single code byte.
    char code = '\0';
};

// Why a decode failed. Callers treat anything other than Ok as "drop the
// message and count it" rather than as a reason to stop reading the feed.
enum class DecodeError : std::uint8_t {
    Ok = 0,
    ShortMessage,    // fewer bytes than this message type requires
    EmptyMessage,    // zero-length message block
};

struct DeepDecodeResult {
    DecodeError error = DecodeError::Ok;
    DeepMessage message;
    bool ok() const { return error == DecodeError::Ok; }
};

// Decode a single DEEP message body (the bytes after the 2-byte length prefix
// that IEX-TP puts in front of each message). Unknown message types decode as
// DeepMessageType::Unknown with error Ok, because an unrecognised type is a
// forward-compatible feed, not a corrupt one.
DeepDecodeResult decode_deep_message(ByteView body);

// Expected wire length for a type byte, or 0 if the type is not known.
std::size_t deep_message_length(std::uint8_t type_byte);

} // namespace iexfh

#endif
