#include "iexfh/deep.hpp"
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

void put_symbol(Bytes& b, const char* text) {
    Symbol s = Symbol::from_text(text);
    for (int i = 0; i < 8; ++i) {
        b.push_back(static_cast<std::uint8_t>(s.bytes[i]));
    }
}

// IEX-TP pads short ASCII fields with spaces. The loop used to index text[i]
// for the whole width, which reads past the terminator whenever the literal
// is shorter than the field -- put_ascii(b, "T1", 4) read one byte off the
// end of a 3-byte literal. Measure the string first, then pad.
void put_ascii(Bytes& b, const char* text, std::size_t width) {
    const std::size_t len = std::strlen(text);
    for (std::size_t i = 0; i < width; ++i) {
        b.push_back(static_cast<std::uint8_t>(i < len ? text[i] : ' '));
    }
}

ByteView view(const Bytes& b) { return ByteView{b.data(), b.size()}; }

// type, event flags, timestamp, symbol, size, price
Bytes price_level(std::uint8_t type_byte, std::uint8_t flags, std::int64_t ts,
                  const char* sym, std::uint32_t size, std::int64_t price) {
    Bytes b;
    put_u8(b, type_byte);
    put_u8(b, flags);
    put_i64(b, ts);
    put_symbol(b, sym);
    put_u32(b, size);
    put_i64(b, price);
    return b;
}

// type, sale condition flags, timestamp, symbol, size, price, trade id
Bytes trade(std::uint8_t type_byte, std::uint8_t flags, std::int64_t ts,
            const char* sym, std::uint32_t size, std::int64_t price,
            std::int64_t trade_id) {
    Bytes b;
    put_u8(b, type_byte);
    put_u8(b, flags);
    put_i64(b, ts);
    put_symbol(b, sym);
    put_u32(b, size);
    put_i64(b, price);
    put_i64(b, trade_id);
    return b;
}

int tnum(DeepMessageType t) { return static_cast<int>(t); }
int enum_num(DecodeError e) { return static_cast<int>(e); }

} // namespace

TEST(deep_length_table_covers_every_known_type) {
    CHECK_EQ(deep_message_length('S'), static_cast<std::size_t>(10));
    CHECK_EQ(deep_message_length('D'), static_cast<std::size_t>(31));
    CHECK_EQ(deep_message_length('H'), static_cast<std::size_t>(22));
    CHECK_EQ(deep_message_length('O'), static_cast<std::size_t>(18));
    CHECK_EQ(deep_message_length('P'), static_cast<std::size_t>(18));
    CHECK_EQ(deep_message_length('E'), static_cast<std::size_t>(18));
    CHECK_EQ(deep_message_length('8'), static_cast<std::size_t>(30));
    CHECK_EQ(deep_message_length('5'), static_cast<std::size_t>(30));
    CHECK_EQ(deep_message_length('T'), static_cast<std::size_t>(38));
    CHECK_EQ(deep_message_length('X'), static_cast<std::size_t>(26));
    CHECK_EQ(deep_message_length('B'), static_cast<std::size_t>(38));
    CHECK_EQ(deep_message_length('A'), static_cast<std::size_t>(80));
}

TEST(deep_length_is_zero_for_an_unknown_type_byte) {
    CHECK_EQ(deep_message_length('Z'), static_cast<std::size_t>(0));
    CHECK_EQ(deep_message_length(0x00), static_cast<std::size_t>(0));
    CHECK_EQ(deep_message_length(0xFF), static_cast<std::size_t>(0));
}

TEST(decode_system_event) {
    Bytes b;
    put_u8(b, 'S');
    put_u8(b, 'O');  // start of regular market hours
    put_i64(b, 1609459200000000000LL);
    CHECK_EQ(b.size(), static_cast<std::size_t>(10));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::SystemEvent));
    CHECK_EQ(r.message.code, 'O');
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(1609459200000000000LL));
}

TEST(decode_security_directory) {
    Bytes b;
    put_u8(b, 'D');
    put_u8(b, 0x80);  // flags: test security
    put_i64(b, 1234567890LL);
    put_symbol(b, "ZVZZT");
    put_u32(b, 100);
    put_i64(b, 991000);  // adjusted POC price, $99.10
    put_u8(b, 1);        // LULD tier 1
    CHECK_EQ(b.size(), static_cast<std::size_t>(31));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::SecurityDirectory));
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(1234567890LL));
    CHECK_EQ(r.message.symbol.str(), std::string("ZVZZT"));
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(100));
    CHECK_EQ(r.message.price, static_cast<Price>(991000));
}

TEST(decode_trading_status) {
    Bytes b;
    put_u8(b, 'H');
    put_u8(b, 'H');  // halted
    put_i64(b, 42LL);
    put_symbol(b, "AAPL");
    put_ascii(b, "T1", 4);
    CHECK_EQ(b.size(), static_cast<std::size_t>(22));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::TradingStatus));
    CHECK_EQ(r.message.code, 'H');
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(42));
    CHECK_EQ(r.message.symbol.str(), std::string("AAPL"));
}

TEST(decode_operational_halt) {
    Bytes b;
    put_u8(b, 'O');
    put_u8(b, 'O');  // operationally halted on IEX
    put_i64(b, 7LL);
    put_symbol(b, "MSFT");
    CHECK_EQ(b.size(), static_cast<std::size_t>(18));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::OperationalHalt));
    CHECK_EQ(r.message.code, 'O');
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(7));
    CHECK_EQ(r.message.symbol.str(), std::string("MSFT"));
}

TEST(decode_short_sale_price_test) {
    Bytes b;
    put_u8(b, 'P');
    put_u8(b, 1);  // short sale price test in effect
    put_i64(b, 99LL);
    put_symbol(b, "GME");
    CHECK_EQ(b.size(), static_cast<std::size_t>(18));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::ShortSalePriceTest));
    CHECK_EQ(r.message.code, static_cast<char>(1));
    CHECK_EQ(r.message.symbol.str(), std::string("GME"));
}

TEST(decode_security_event) {
    Bytes b;
    put_u8(b, 'E');
    put_u8(b, 'O');  // opening process complete
    put_i64(b, 555LL);
    put_symbol(b, "SPY");
    CHECK_EQ(b.size(), static_cast<std::size_t>(18));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::SecurityEvent));
    CHECK_EQ(r.message.code, 'O');
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(555));
    CHECK_EQ(r.message.symbol.str(), std::string("SPY"));
}

TEST(decode_price_level_update_buy_side) {
    Bytes b = price_level('8', 0x01, 1000000000LL, "AAPL", 200, 1865000);
    CHECK_EQ(b.size(), static_cast<std::size_t>(30));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::PriceLevelUpdate));
    CHECK_EQ(static_cast<int>(r.message.side), static_cast<int>(Side::Buy));
    CHECK_EQ(r.message.event_processed, true);
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(1000000000LL));
    CHECK_EQ(r.message.symbol.str(), std::string("AAPL"));
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(200));
    CHECK_EQ(r.message.price, static_cast<Price>(1865000));
}

TEST(decode_price_level_update_sell_side) {
    Bytes b = price_level('5', 0x01, 2000000000LL, "AAPL", 300, 1866000);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::PriceLevelUpdate));
    CHECK_EQ(static_cast<int>(r.message.side), static_cast<int>(Side::Sell));
    CHECK_EQ(r.message.price, static_cast<Price>(1866000));
}

TEST(price_level_side_depends_only_on_the_type_byte) {
    Bytes buy = price_level('8', 0, 1, "X", 1, 1);
    Bytes sell = price_level('5', 0, 1, "X", 1, 1);
    CHECK_EQ(static_cast<int>(decode_deep_message(view(buy)).message.side),
             static_cast<int>(Side::Buy));
    CHECK_EQ(static_cast<int>(decode_deep_message(view(sell)).message.side),
             static_cast<int>(Side::Sell));
}

TEST(price_level_event_flags_bit_zero_clear_means_more_to_come) {
    Bytes b = price_level('8', 0x00, 1, "AAPL", 100, 1000);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.event_processed, false);
}

TEST(price_level_event_flags_ignores_the_other_bits) {
    Bytes clear = price_level('8', 0xFE, 1, "AAPL", 100, 1000);
    Bytes set = price_level('8', 0xFF, 1, "AAPL", 100, 1000);
    CHECK_EQ(decode_deep_message(view(clear)).message.event_processed, false);
    CHECK_EQ(decode_deep_message(view(set)).message.event_processed, true);
}

TEST(price_level_zero_size_removes_the_level) {
    Bytes b = price_level('5', 0x01, 1, "AAPL", 0, 1870000);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(0));
    CHECK_EQ(r.message.price, static_cast<Price>(1870000));
}

TEST(price_level_accepts_the_maximum_u32_size) {
    Bytes b = price_level('8', 0x01, 1, "AAPL", 4294967295u, 1000);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(4294967295u));
}

TEST(price_level_accepts_a_price_of_zero) {
    Bytes b = price_level('8', 0x01, 1, "AAPL", 100, 0);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.price, static_cast<Price>(0));
}

TEST(price_level_round_trips_a_negative_price) {
    // Reference and collar prices can be negative, so the sign bit has to
    // survive the byte-by-byte assembly.
    Bytes b = price_level('8', 0x01, 1, "AAPL", 100, -12345678LL);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.price, static_cast<Price>(-12345678LL));
}

TEST(decode_round_trips_a_price_of_negative_one) {
    Bytes b = price_level('5', 0x01, -5LL, "AAPL", 1, -1LL);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.price, static_cast<Price>(-1));
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(-5));
}

TEST(decode_trade_report) {
    Bytes b = trade('T', 0x40, 1700000000000000000LL, "NVDA", 500, 4500000,
                    123456789LL);
    CHECK_EQ(b.size(), static_cast<std::size_t>(38));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::TradeReport));
    CHECK_EQ(r.message.code, static_cast<char>(0x40));
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(1700000000000000000LL));
    CHECK_EQ(r.message.symbol.str(), std::string("NVDA"));
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(500));
    CHECK_EQ(r.message.price, static_cast<Price>(4500000));
    CHECK_EQ(r.message.trade_id, static_cast<std::int64_t>(123456789LL));
}

TEST(decode_trade_break) {
    Bytes b = trade('B', 0x00, 55LL, "TSLA", 10, 2500000, 987654321LL);
    CHECK_EQ(b.size(), static_cast<std::size_t>(38));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::TradeBreak));
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(55));
    CHECK_EQ(r.message.symbol.str(), std::string("TSLA"));
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(10));
    CHECK_EQ(r.message.price, static_cast<Price>(2500000));
    CHECK_EQ(r.message.trade_id, static_cast<std::int64_t>(987654321LL));
}

TEST(decode_trade_report_with_a_large_trade_id) {
    Bytes b = trade('T', 0, 1, "AAPL", 1, 1, 9223372036854775807LL);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.trade_id, static_cast<std::int64_t>(9223372036854775807LL));
}

TEST(decode_official_price) {
    Bytes b;
    put_u8(b, 'X');
    put_u8(b, 'Q');  // official opening price
    put_i64(b, 777LL);
    put_symbol(b, "AAPL");
    put_i64(b, 1900000);
    CHECK_EQ(b.size(), static_cast<std::size_t>(26));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::OfficialPrice));
    CHECK_EQ(r.message.code, 'Q');
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(777));
    CHECK_EQ(r.message.symbol.str(), std::string("AAPL"));
    CHECK_EQ(r.message.price, static_cast<Price>(1900000));
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(0));
    CHECK_EQ(r.message.trade_id, static_cast<std::int64_t>(0));
}

TEST(decode_official_price_reads_price_right_after_the_symbol) {
    // 'X' has no size field, so the price sits at offset 18, not 22.
    Bytes b;
    put_u8(b, 'X');
    put_u8(b, 'M');
    put_i64(b, 1LL);
    put_symbol(b, "F");
    put_i64(b, -2500);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.price, static_cast<Price>(-2500));
}

TEST(decode_auction_information) {
    Bytes b;
    put_u8(b, 'A');
    put_u8(b, 'O');  // opening auction
    put_i64(b, 1600000000000000000LL);
    put_symbol(b, "AAPL");
    put_u32(b, 20000);     // paired shares
    put_i64(b, 1870000);   // reference price
    put_i64(b, 1871000);   // indicative clearing price
    put_u32(b, 5000);      // imbalance shares
    put_u8(b, 'B');        // imbalance side
    put_u8(b, 2);          // extension number
    put_u32(b, 34200);     // scheduled auction time
    put_i64(b, 1872000);   // auction book clearing price
    put_i64(b, 1869000);   // collar reference price
    put_i64(b, 1700000);   // lower auction collar
    put_i64(b, 2000000);   // upper auction collar
    CHECK_EQ(b.size(), static_cast<std::size_t>(80));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::AuctionInformation));
    CHECK_EQ(r.message.code, 'O');
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(1600000000000000000LL));
    CHECK_EQ(r.message.symbol.str(), std::string("AAPL"));
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(20000));
    CHECK_EQ(r.message.price, static_cast<Price>(1870000));
}

TEST(decode_unknown_type_is_not_an_error) {
    Bytes b;
    put_u8(b, 'Z');
    put_u8(b, 1);
    put_i64(b, 1LL);

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::Ok));
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::Unknown));
    CHECK_EQ(r.message.code, 'Z');
}

TEST(decode_unknown_single_byte_type_is_not_short) {
    Bytes b;
    put_u8(b, 0x7E);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::Unknown));
    CHECK_EQ(r.message.code, static_cast<char>(0x7E));
}

TEST(decode_empty_body_is_empty_message) {
    DeepDecodeResult r = decode_deep_message(ByteView{nullptr, 0});
    CHECK(!r.ok());
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::EmptyMessage));
}

TEST(decode_zero_size_view_over_a_real_buffer_is_empty_message) {
    Bytes b = price_level('8', 1, 1, "AAPL", 1, 1);
    DeepDecodeResult r = decode_deep_message(ByteView{b.data(), 0});
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::EmptyMessage));
}

TEST(decode_one_byte_short_price_level_update) {
    Bytes b = price_level('8', 0x01, 1, "AAPL", 100, 1000);
    b.pop_back();
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::ShortMessage));
}

TEST(decode_one_byte_short_system_event) {
    Bytes b;
    put_u8(b, 'S');
    put_u8(b, 'O');
    put_i64(b, 1LL);
    b.pop_back();
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::ShortMessage));
}

TEST(decode_one_byte_short_trade_report) {
    Bytes b = trade('T', 0, 1, "AAPL", 1, 1, 1);
    b.pop_back();
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::ShortMessage));
}

TEST(decode_one_byte_short_auction_information) {
    Bytes b;
    put_u8(b, 'A');
    put_u8(b, 'O');
    put_i64(b, 1LL);
    put_symbol(b, "AAPL");
    while (b.size() < 79) put_u8(b, 0);
    CHECK_EQ(b.size(), static_cast<std::size_t>(79));
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::ShortMessage));
}

TEST(decode_type_byte_only_for_a_known_type_is_short) {
    Bytes b;
    put_u8(b, 'T');
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::ShortMessage));
}

TEST(decode_short_security_directory) {
    Bytes b;
    put_u8(b, 'D');
    put_u8(b, 0);
    put_i64(b, 1LL);
    put_symbol(b, "ZVZZT");
    put_u32(b, 100);
    put_i64(b, 1LL);
    // LULD tier byte missing: 30 of the 31 bytes.
    CHECK_EQ(b.size(), static_cast<std::size_t>(30));
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::ShortMessage));
}

TEST(decode_short_official_price) {
    Bytes b;
    put_u8(b, 'X');
    put_u8(b, 'Q');
    put_i64(b, 1LL);
    put_symbol(b, "AAPL");
    put_u32(b, 0);  // only 4 of the 8 price bytes arrived
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK_EQ(enum_num(r.error), enum_num(DecodeError::ShortMessage));
}

TEST(decode_tolerates_a_body_longer_than_declared) {
    // A future protocol revision appends fields; the prefix still decodes.
    Bytes b = price_level('8', 0x01, 123LL, "AAPL", 400, 1865000);
    for (int i = 0; i < 12; ++i) put_u8(b, 0xAB);
    CHECK_EQ(b.size(), static_cast<std::size_t>(42));

    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(tnum(r.message.type), tnum(DeepMessageType::PriceLevelUpdate));
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(400));
    CHECK_EQ(r.message.price, static_cast<Price>(1865000));
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(123));
}

TEST(decode_tolerates_a_long_system_event_body) {
    Bytes b;
    put_u8(b, 'S');
    put_u8(b, 'C');
    put_i64(b, 9LL);
    put_u16(b, 0xFFFF);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.code, 'C');
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(9));
}

TEST(decode_reads_little_endian_not_big_endian) {
    Bytes b = price_level('8', 0x01, 1, "AAPL", 0x01020304u, 0);
    CHECK_EQ(b[18], static_cast<std::uint8_t>(0x04));
    CHECK_EQ(b[21], static_cast<std::uint8_t>(0x01));
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(0x01020304u));
}

TEST(decode_handles_an_unaligned_body_pointer) {
    // Bodies come out of a packet at arbitrary offsets, so decoding must not
    // depend on the body starting at an aligned address.
    Bytes padded;
    put_u8(padded, 0xFF);
    Bytes b = trade('T', 0x80, -7LL, "BRK A", 9, -250000LL, -3LL);
    padded.insert(padded.end(), b.begin(), b.end());

    DeepDecodeResult r =
        decode_deep_message(ByteView{padded.data() + 1, b.size()});
    CHECK(r.ok());
    CHECK_EQ(r.message.symbol.str(), std::string("BRK A"));
    CHECK_EQ(r.message.timestamp, static_cast<Timestamp>(-7));
    CHECK_EQ(r.message.price, static_cast<Price>(-250000));
    CHECK_EQ(r.message.trade_id, static_cast<std::int64_t>(-3));
}

TEST(decode_leaves_unused_fields_at_their_defaults) {
    Bytes b;
    put_u8(b, 'S');
    put_u8(b, 'S');
    put_i64(b, 1LL);
    DeepDecodeResult r = decode_deep_message(view(b));
    CHECK(r.ok());
    CHECK_EQ(r.message.size, static_cast<std::uint32_t>(0));
    CHECK_EQ(r.message.price, static_cast<Price>(0));
    CHECK_EQ(r.message.trade_id, static_cast<std::int64_t>(0));
    CHECK_EQ(r.message.event_processed, false);
    CHECK_EQ(r.message.symbol.str(), std::string(""));
}
