#include "iexfh/deep.hpp"

namespace iexfh {
namespace {

// Every integer is assembled byte by byte. The buffer is a slice of a captured
// packet, so it has no alignment guarantee and casting to a wider pointer type
// would be undefined behaviour (and a real fault on strict-alignment targets).
std::uint32_t rd_u32(const std::uint8_t* p) {
    std::uint32_t v = 0;
    for (int i = 3; i >= 0; --i) {
        v = (v << 8) | static_cast<std::uint32_t>(p[i]);
    }
    return v;
}

std::uint64_t rd_u64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | static_cast<std::uint64_t>(p[i]);
    }
    return v;
}

// Prices and timestamps are signed. Reinterpreting the assembled two's
// complement pattern as int64_t is implementation defined before C++20, so go
// through the conversion explicitly to keep negative prices round-tripping.
std::int64_t rd_i64(const std::uint8_t* p) {
    const std::uint64_t bits = rd_u64(p);
    std::int64_t out = 0;
    std::memcpy(&out, &bits, sizeof(out));
    return out;
}

} // namespace

std::size_t deep_message_length(std::uint8_t type_byte) {
    switch (type_byte) {
        case 'S': return 10;
        case 'D': return 31;
        case 'H': return 22;
        case 'O': return 18;
        case 'P': return 18;
        case 'E': return 18;
        case '8': return 30;
        case '5': return 30;
        case 'T': return 38;
        case 'X': return 26;
        case 'B': return 38;
        case 'A': return 80;
        default:  return 0;
    }
}

DeepDecodeResult decode_deep_message(ByteView body) {
    DeepDecodeResult result;

    if (body.empty()) {
        result.error = DecodeError::EmptyMessage;
        return result;
    }

    const std::uint8_t* p = body.data;
    const std::uint8_t type_byte = p[0];
    const std::size_t need = deep_message_length(type_byte);

    if (need == 0) {
        // Not a type we know. IEX adds message types within a protocol version,
        // so this is a forward-compatible feed rather than a corrupt one: hand
        // the caller the type byte and let it decide whether to care.
        result.message.type = DeepMessageType::Unknown;
        result.message.code = static_cast<char>(type_byte);
        return result;
    }

    if (body.size < need) {
        result.error = DecodeError::ShortMessage;
        return result;
    }

    // A body longer than the declared length is accepted on purpose. IEX
    // extends an existing message type by appending fields, so an equality
    // check on length would reject the whole feed on the next revision. Decode
    // the prefix we understand and ignore the tail.

    DeepMessage& m = result.message;
    m.code = static_cast<char>(p[1]);

    switch (type_byte) {
        case 'S': // type, system event, timestamp
            m.type = DeepMessageType::SystemEvent;
            m.timestamp = rd_i64(p + 2);
            break;

        case 'D': // type, flags, timestamp, symbol, round lot, adj POC, LULD tier
            m.type = DeepMessageType::SecurityDirectory;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            m.size = rd_u32(p + 18);   // round lot size
            m.price = rd_i64(p + 22);  // adjusted POC price
            break;

        case 'H': // type, trading status, timestamp, symbol, reason[4]
            m.type = DeepMessageType::TradingStatus;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            break;

        case 'O':
            m.type = DeepMessageType::OperationalHalt;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            break;

        case 'P':
            m.type = DeepMessageType::ShortSalePriceTest;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            break;

        case 'E':
            m.type = DeepMessageType::SecurityEvent;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            break;

        case '8': // price level update, buy side
        case '5': // price level update, sell side
            m.type = DeepMessageType::PriceLevelUpdate;
            m.side = (type_byte == '8') ? Side::Buy : Side::Sell;
            // Event flags bit 0 is "event processing complete": the book is in a
            // consistent state once this message has been applied.
            m.event_processed = (p[1] & 0x01) != 0;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            m.size = rd_u32(p + 18);
            m.price = rd_i64(p + 22);
            break;

        case 'T':
        case 'B':
            m.type = (type_byte == 'T') ? DeepMessageType::TradeReport
                                        : DeepMessageType::TradeBreak;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            m.size = rd_u32(p + 18);
            m.price = rd_i64(p + 22);
            m.trade_id = rd_i64(p + 30);
            break;

        case 'X':
            m.type = DeepMessageType::OfficialPrice;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            m.price = rd_i64(p + 18);
            break;

        case 'A':
            // DeepMessage has one size and one price slot, so the auction's ten
            // numeric fields do not all fit. Keep the two a consumer needs most:
            // paired shares and the auction reference price.
            m.type = DeepMessageType::AuctionInformation;
            m.timestamp = rd_i64(p + 2);
            m.symbol = Symbol::from_wire(p + 10);
            m.size = rd_u32(p + 18);   // paired shares
            m.price = rd_i64(p + 22);  // reference price
            break;

        default:
            // Unreachable: deep_message_length returned non-zero above.
            m.type = DeepMessageType::Unknown;
            break;
    }

    return result;
}

} // namespace iexfh
