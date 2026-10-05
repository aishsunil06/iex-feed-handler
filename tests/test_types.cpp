#include "iexfh/types.hpp"
#include "framework.hpp"

#include <cstdint>
#include <vector>

using namespace iexfh;

namespace {

std::vector<std::uint8_t> wire_symbol(const char* eight) {
    std::vector<std::uint8_t> b;
    for (int i = 0; i < 8; ++i) {
        b.push_back(static_cast<std::uint8_t>(eight[i]));
    }
    return b;
}

} // namespace

TEST(symbol_from_text_round_trips_through_str) {
    Symbol s = Symbol::from_text("AAPL");
    CHECK_EQ(s.str(), std::string("AAPL"));
}

TEST(symbol_from_text_pads_short_names_with_spaces) {
    Symbol s = Symbol::from_text("F");
    CHECK_EQ(s.bytes[0], 'F');
    for (int i = 1; i < 8; ++i) {
        CHECK_EQ(s.bytes[i], ' ');
    }
}

TEST(symbol_from_text_fills_an_exactly_eight_char_name) {
    Symbol s = Symbol::from_text("ABCDEFGH");
    CHECK_EQ(s.str(), std::string("ABCDEFGH"));
    CHECK_EQ(s.bytes[7], 'H');
}

TEST(symbol_from_wire_round_trips_padded_bytes) {
    std::vector<std::uint8_t> bytes = wire_symbol("ZVZZT   ");
    Symbol s = Symbol::from_wire(bytes.data());
    CHECK_EQ(s.str(), std::string("ZVZZT"));
    CHECK(s == Symbol::from_text("ZVZZT"));
}

TEST(symbol_str_strips_trailing_but_not_interior_spaces) {
    std::vector<std::uint8_t> bytes = wire_symbol("BRK A   ");
    Symbol s = Symbol::from_wire(bytes.data());
    CHECK_EQ(s.str(), std::string("BRK A"));
}

TEST(symbol_equality_matches_on_identical_bytes) {
    CHECK(Symbol::from_text("SPY") == Symbol::from_text("SPY"));
}

TEST(symbol_inequality_catches_a_one_byte_difference) {
    CHECK(Symbol::from_text("SPY") != Symbol::from_text("SPZ"));
    CHECK(Symbol::from_text("SPY") != Symbol::from_text("SPYG"));
}

TEST(symbol_hash_agrees_for_equal_symbols) {
    SymbolHash h;
    CHECK_EQ(h(Symbol::from_text("MSFT")), h(Symbol::from_text("MSFT")));
    std::vector<std::uint8_t> bytes = wire_symbol("MSFT    ");
    CHECK_EQ(h(Symbol::from_wire(bytes.data())), h(Symbol::from_text("MSFT")));
}

TEST(symbol_hash_differs_for_a_one_byte_change) {
    SymbolHash h;
    CHECK(h(Symbol::from_text("MSFT")) != h(Symbol::from_text("MSFU")));
}

TEST(byteview_subview_offsets_into_the_parent) {
    std::vector<std::uint8_t> buf = {0, 1, 2, 3, 4, 5, 6, 7};
    ByteView all{buf.data(), buf.size()};
    ByteView tail = all.subview(5, 3);
    CHECK_EQ(tail.size, static_cast<std::size_t>(3));
    CHECK_EQ(tail.data[0], static_cast<std::uint8_t>(5));
    CHECK_EQ(tail.data[2], static_cast<std::uint8_t>(7));

    ByteView mid = all.subview(2, 2);
    CHECK_EQ(mid.data[0], static_cast<std::uint8_t>(2));
    CHECK(!mid.empty());
    CHECK(all.subview(3, 0).empty());
}

TEST(price_scale_splits_dollars_and_ten_thousandths) {
    const Price p = 1234567;  // $123.4567
    CHECK_EQ(p / kPriceScale, static_cast<Price>(123));
    CHECK_EQ(p % kPriceScale, static_cast<Price>(4567));
    CHECK_EQ(static_cast<Price>(123) * kPriceScale + 4567, p);
}
