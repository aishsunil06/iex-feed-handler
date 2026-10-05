#include "framework.hpp"
#include "iexfh/book.hpp"

using namespace iexfh;

namespace {

Symbol sym(const char* text) { return Symbol::from_text(text); }

DeepMessage plu(const char* s, Side side, Price price, std::uint32_t size) {
    DeepMessage m;
    m.type = DeepMessageType::PriceLevelUpdate;
    m.symbol = sym(s);
    m.side = side;
    m.price = price;
    m.size = size;
    return m;
}

DeepMessage trade(const char* s, Price price, std::uint32_t size) {
    DeepMessage m;
    m.type = DeepMessageType::TradeReport;
    m.symbol = sym(s);
    m.price = price;
    m.size = size;
    return m;
}

DeepMessage status(const char* s, char code) {
    DeepMessage m;
    m.type = DeepMessageType::TradingStatus;
    m.symbol = sym(s);
    m.code = code;
    return m;
}

DeepMessage typed(const char* s, DeepMessageType type) {
    DeepMessage m;
    m.type = type;
    m.symbol = sym(s);
    return m;
}

} // namespace

TEST(book_empty_has_no_levels) {
    OrderBook b;
    CHECK(b.empty());
    CHECK_EQ(b.bid_levels(), std::size_t(0));
    CHECK_EQ(b.ask_levels(), std::size_t(0));
}

TEST(book_empty_best_bid_false) {
    OrderBook b;
    Level l;
    CHECK(!b.best_bid(l));
}

TEST(book_empty_best_ask_false) {
    OrderBook b;
    Level l;
    CHECK(!b.best_ask(l));
}

TEST(book_empty_best_bid_does_not_touch_out) {
    OrderBook b;
    Level l{12345, 777};
    CHECK(!b.best_bid(l));
    CHECK_EQ(l.price, Price(12345));
    CHECK_EQ(l.size, std::uint32_t(777));
}

TEST(book_empty_best_ask_does_not_touch_out) {
    OrderBook b;
    Level l{12345, 777};
    CHECK(!b.best_ask(l));
    CHECK_EQ(l.price, Price(12345));
    CHECK_EQ(l.size, std::uint32_t(777));
}

TEST(book_empty_spread_false) {
    OrderBook b;
    Price p = 999;
    CHECK(!b.spread(p));
    CHECK_EQ(p, Price(999));
}

TEST(book_empty_midpoint_false) {
    OrderBook b;
    Price p = 999;
    CHECK(!b.midpoint(p));
    CHECK_EQ(p, Price(999));
}

TEST(book_empty_not_crossed) {
    OrderBook b;
    CHECK(!b.crossed());
}

TEST(book_empty_depth_queries_are_empty) {
    OrderBook b;
    CHECK(b.bids(5).empty());
    CHECK(b.asks(5).empty());
}

TEST(book_single_bid) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 100);
    Level l;
    CHECK(b.best_bid(l));
    CHECK_EQ(l.price, Price(1000000));
    CHECK_EQ(l.size, std::uint32_t(100));
    CHECK_EQ(b.bid_levels(), std::size_t(1));
    CHECK(!b.empty());
}

TEST(book_single_bid_leaves_ask_side_empty) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 100);
    Level l;
    CHECK(!b.best_ask(l));
    Price p = 0;
    CHECK(!b.spread(p));
    CHECK(!b.crossed());
}

TEST(book_single_ask) {
    OrderBook b;
    b.apply(Side::Sell, 1000100, 250);
    Level l;
    CHECK(b.best_ask(l));
    CHECK_EQ(l.price, Price(1000100));
    CHECK_EQ(l.size, std::uint32_t(250));
    CHECK_EQ(b.ask_levels(), std::size_t(1));
}

TEST(book_better_bid_becomes_best) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 100);
    b.apply(Side::Buy, 1000050, 10);
    Level l;
    CHECK(b.best_bid(l));
    CHECK_EQ(l.price, Price(1000050));
    CHECK_EQ(l.size, std::uint32_t(10));
}

TEST(book_worse_bid_does_not_become_best) {
    OrderBook b;
    b.apply(Side::Buy, 1000050, 10);
    b.apply(Side::Buy, 999900, 5000);
    Level l;
    CHECK(b.best_bid(l));
    CHECK_EQ(l.price, Price(1000050));
    CHECK_EQ(b.bid_levels(), std::size_t(2));
}

TEST(book_better_ask_becomes_best) {
    OrderBook b;
    b.apply(Side::Sell, 1000200, 100);
    b.apply(Side::Sell, 1000100, 7);
    Level l;
    CHECK(b.best_ask(l));
    CHECK_EQ(l.price, Price(1000100));
    CHECK_EQ(l.size, std::uint32_t(7));
}

TEST(book_worse_ask_does_not_become_best) {
    OrderBook b;
    b.apply(Side::Sell, 1000100, 7);
    b.apply(Side::Sell, 1000300, 900);
    Level l;
    CHECK(b.best_ask(l));
    CHECK_EQ(l.price, Price(1000100));
    CHECK_EQ(b.ask_levels(), std::size_t(2));
}

TEST(book_update_replaces_size_not_adds) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 100);
    b.apply(Side::Buy, 1000000, 300);
    Level l;
    CHECK(b.best_bid(l));
    CHECK_EQ(l.size, std::uint32_t(300));
    CHECK_EQ(b.bid_levels(), std::size_t(1));
}

TEST(book_update_can_shrink_a_level) {
    OrderBook b;
    b.apply(Side::Sell, 1000100, 900);
    b.apply(Side::Sell, 1000100, 1);
    Level l;
    CHECK(b.best_ask(l));
    CHECK_EQ(l.size, std::uint32_t(1));
}

TEST(book_zero_size_removes_bid_level) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 100);
    b.apply(Side::Buy, 1000000, 0);
    CHECK_EQ(b.bid_levels(), std::size_t(0));
    CHECK(b.empty());
}

TEST(book_zero_size_removes_ask_level) {
    OrderBook b;
    b.apply(Side::Sell, 1000100, 100);
    b.apply(Side::Sell, 1000100, 0);
    CHECK_EQ(b.ask_levels(), std::size_t(0));
}

TEST(book_remove_unknown_bid_is_noop) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 100);
    b.apply(Side::Buy, 12345, 0);
    CHECK_EQ(b.bid_levels(), std::size_t(1));
}

TEST(book_remove_unknown_level_on_empty_book_is_noop) {
    OrderBook b;
    b.apply(Side::Buy, 500, 0);
    b.apply(Side::Sell, 500, 0);
    CHECK(b.empty());
}

TEST(book_removing_best_bid_promotes_second) {
    OrderBook b;
    b.apply(Side::Buy, 1000050, 10);
    b.apply(Side::Buy, 1000000, 20);
    b.apply(Side::Buy, 1000050, 0);
    Level l;
    CHECK(b.best_bid(l));
    CHECK_EQ(l.price, Price(1000000));
    CHECK_EQ(l.size, std::uint32_t(20));
}

TEST(book_removing_best_ask_promotes_second) {
    OrderBook b;
    b.apply(Side::Sell, 1000100, 10);
    b.apply(Side::Sell, 1000200, 20);
    b.apply(Side::Sell, 1000100, 0);
    Level l;
    CHECK(b.best_ask(l));
    CHECK_EQ(l.price, Price(1000200));
}

TEST(book_bids_are_descending) {
    OrderBook b;
    b.apply(Side::Buy, 999900, 1);
    b.apply(Side::Buy, 1000050, 2);
    b.apply(Side::Buy, 1000000, 3);
    std::vector<Level> v = b.bids(3);
    CHECK_EQ(v.size(), std::size_t(3));
    CHECK_EQ(v[0].price, Price(1000050));
    CHECK_EQ(v[1].price, Price(1000000));
    CHECK_EQ(v[2].price, Price(999900));
    CHECK_EQ(v[0].size, std::uint32_t(2));
}

TEST(book_asks_are_ascending) {
    OrderBook b;
    b.apply(Side::Sell, 1000300, 1);
    b.apply(Side::Sell, 1000100, 2);
    b.apply(Side::Sell, 1000200, 3);
    std::vector<Level> v = b.asks(3);
    CHECK_EQ(v.size(), std::size_t(3));
    CHECK_EQ(v[0].price, Price(1000100));
    CHECK_EQ(v[1].price, Price(1000200));
    CHECK_EQ(v[2].price, Price(1000300));
}

TEST(book_depth_clamps_to_available_bids) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Buy, 999900, 1);
    std::vector<Level> v = b.bids(10);
    CHECK_EQ(v.size(), std::size_t(2));
}

TEST(book_depth_truncates_bids) {
    OrderBook b;
    for (int i = 0; i < 5; ++i) b.apply(Side::Buy, 1000000 - i * 100, 1);
    std::vector<Level> v = b.bids(2);
    CHECK_EQ(v.size(), std::size_t(2));
    CHECK_EQ(v[0].price, Price(1000000));
    CHECK_EQ(v[1].price, Price(999900));
}

TEST(book_depth_truncates_asks) {
    OrderBook b;
    for (int i = 0; i < 5; ++i) b.apply(Side::Sell, 1000100 + i * 100, 1);
    std::vector<Level> v = b.asks(3);
    CHECK_EQ(v.size(), std::size_t(3));
    CHECK_EQ(v[2].price, Price(1000300));
}

TEST(book_depth_zero_returns_empty) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000100, 1);
    CHECK(b.bids(0).empty());
    CHECK(b.asks(0).empty());
}

TEST(book_spread_normal) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000100, 1);
    Price s = 0;
    CHECK(b.spread(s));
    CHECK_EQ(s, Price(100));
}

TEST(book_spread_one_tick) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000001, 1);
    Price s = 0;
    CHECK(b.spread(s));
    CHECK_EQ(s, Price(1));
}

TEST(book_spread_locked_is_zero) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000000, 1);
    Price s = 7;
    CHECK(b.spread(s));
    CHECK_EQ(s, Price(0));
}

TEST(book_spread_crossed_is_negative) {
    OrderBook b;
    b.apply(Side::Buy, 1000200, 1);
    b.apply(Side::Sell, 1000000, 1);
    Price s = 0;
    CHECK(b.spread(s));
    CHECK_EQ(s, Price(-200));
}

TEST(book_spread_uses_best_of_each_side) {
    OrderBook b;
    b.apply(Side::Buy, 999000, 1);
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000100, 1);
    b.apply(Side::Sell, 1002000, 1);
    Price s = 0;
    CHECK(b.spread(s));
    CHECK_EQ(s, Price(100));
}

TEST(book_midpoint_even_sum) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000100, 1);
    Price m = 0;
    CHECK(b.midpoint(m));
    CHECK_EQ(m, Price(1000050));
}

TEST(book_midpoint_odd_sum_rounds_down) {
    OrderBook b;
    b.apply(Side::Buy, 1000001, 1);
    b.apply(Side::Sell, 1000002, 1);
    Price m = 0;
    CHECK(b.midpoint(m));
    CHECK_EQ(m, Price(1000001));
}

TEST(book_midpoint_negative_odd_sum_floors_toward_negative_infinity) {
    OrderBook b;
    b.apply(Side::Buy, -3, 1);
    b.apply(Side::Sell, -2, 1);
    Price m = 0;
    CHECK(b.midpoint(m));
    // Sum is -5, so the floor is -3 and not the -2 that truncation would give.
    CHECK_EQ(m, Price(-3));
}

TEST(book_negative_prices_order_correctly) {
    OrderBook b;
    b.apply(Side::Buy, -500, 1);
    b.apply(Side::Buy, -100, 2);
    b.apply(Side::Sell, -50, 3);
    b.apply(Side::Sell, 10, 4);
    Level bid, ask;
    CHECK(b.best_bid(bid));
    CHECK(b.best_ask(ask));
    CHECK_EQ(bid.price, Price(-100));
    CHECK_EQ(ask.price, Price(-50));
    Price s = 0;
    CHECK(b.spread(s));
    CHECK_EQ(s, Price(50));
    CHECK(!b.crossed());
}

TEST(book_clear_empties_both_sides) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000100, 1);
    b.clear();
    CHECK(b.empty());
    CHECK_EQ(b.bid_levels(), std::size_t(0));
    CHECK_EQ(b.ask_levels(), std::size_t(0));
}

TEST(book_clear_then_reuse) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.clear();
    b.apply(Side::Buy, 999000, 5);
    Level l;
    CHECK(b.best_bid(l));
    CHECK_EQ(l.price, Price(999000));
}

TEST(book_not_crossed_normal) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000100, 1);
    CHECK(!b.crossed());
}

TEST(book_locked_counts_as_crossed) {
    OrderBook b;
    b.apply(Side::Buy, 1000000, 1);
    b.apply(Side::Sell, 1000000, 1);
    CHECK(b.crossed());
}

TEST(book_crossed_when_bid_above_ask) {
    OrderBook b;
    b.apply(Side::Buy, 1000500, 1);
    b.apply(Side::Sell, 1000000, 1);
    CHECK(b.crossed());
}

TEST(book_uncrosses_when_offending_level_removed) {
    OrderBook b;
    b.apply(Side::Buy, 1000500, 1);
    b.apply(Side::Buy, 999000, 1);
    b.apply(Side::Sell, 1000000, 1);
    CHECK(b.crossed());
    b.apply(Side::Buy, 1000500, 0);
    CHECK(!b.crossed());
}

TEST(manager_starts_empty) {
    BookManager m;
    CHECK_EQ(m.symbol_count(), std::size_t(0));
    CHECK_EQ(m.updates_applied(), std::uint64_t(0));
    CHECK_EQ(m.trades_seen(), std::uint64_t(0));
    CHECK_EQ(m.crossed_books_observed(), std::uint64_t(0));
}

TEST(manager_price_level_update_applies_and_counts) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    CHECK_EQ(m.updates_applied(), std::uint64_t(1));
    CHECK_EQ(m.symbol_count(), std::size_t(1));
    const OrderBook* b = m.find(sym("AAPL"));
    CHECK(b != nullptr);
    Level l;
    CHECK(b->best_bid(l));
    CHECK_EQ(l.price, Price(1000000));
    CHECK_EQ(l.size, std::uint32_t(100));
}

TEST(manager_sell_side_update_goes_to_ask_side) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Sell, 1000100, 50));
    const OrderBook* b = m.find(sym("AAPL"));
    CHECK(b != nullptr);
    Level l;
    CHECK(b->best_ask(l));
    CHECK_EQ(l.price, Price(1000100));
    CHECK(!b->best_bid(l));
}

TEST(manager_zero_size_update_still_counts_as_applied) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Buy, 1000000, 0));
    CHECK_EQ(m.updates_applied(), std::uint64_t(1));
    const OrderBook* b = m.find(sym("AAPL"));
    CHECK(b != nullptr);
    CHECK(b->empty());
}

TEST(manager_counts_crossing_once_per_update) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Sell, 1000000, 10));
    CHECK_EQ(m.crossed_books_observed(), std::uint64_t(0));
    m.on_message(plu("AAPL", Side::Buy, 1000500, 10));
    CHECK_EQ(m.crossed_books_observed(), std::uint64_t(1));
    // Still crossed, so the next update counts again. One observation per
    // update, not one per distinct crossing episode.
    m.on_message(plu("AAPL", Side::Buy, 1000600, 10));
    CHECK_EQ(m.crossed_books_observed(), std::uint64_t(2));
}

TEST(manager_does_not_repair_a_crossed_book) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Sell, 1000000, 10));
    m.on_message(plu("AAPL", Side::Buy, 1000500, 10));
    const OrderBook* b = m.find(sym("AAPL"));
    CHECK(b != nullptr);
    CHECK(b->crossed());
    CHECK_EQ(b->bid_levels(), std::size_t(1));
    CHECK_EQ(b->ask_levels(), std::size_t(1));
}

TEST(manager_trade_counts_but_does_not_change_book) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    m.on_message(trade("AAPL", 1000000, 40));
    CHECK_EQ(m.trades_seen(), std::uint64_t(1));
    CHECK_EQ(m.updates_applied(), std::uint64_t(1));
    const OrderBook* b = m.find(sym("AAPL"));
    CHECK(b != nullptr);
    Level l;
    CHECK(b->best_bid(l));
    CHECK_EQ(l.size, std::uint32_t(100));
}

TEST(manager_trade_for_unseen_symbol_creates_no_book) {
    BookManager m;
    m.on_message(trade("ZZZZ", 1000000, 40));
    CHECK_EQ(m.trades_seen(), std::uint64_t(1));
    CHECK_EQ(m.symbol_count(), std::size_t(0));
}

TEST(manager_halt_status_empties_that_book) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    m.on_message(plu("MSFT", Side::Buy, 2000000, 200));
    m.on_message(status("AAPL", 'H'));
    const OrderBook* a = m.find(sym("AAPL"));
    const OrderBook* b = m.find(sym("MSFT"));
    CHECK(a != nullptr);
    CHECK(b != nullptr);
    CHECK(a->empty());
    CHECK(!b->empty());
}

TEST(manager_non_halt_status_is_noop) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    m.on_message(status("AAPL", 'T'));
    m.on_message(status("AAPL", 'P'));
    const OrderBook* a = m.find(sym("AAPL"));
    CHECK(a != nullptr);
    CHECK(!a->empty());
}

TEST(manager_halt_for_unseen_symbol_creates_no_book) {
    BookManager m;
    m.on_message(status("NOPE", 'H'));
    CHECK_EQ(m.symbol_count(), std::size_t(0));
    CHECK(m.find(sym("NOPE")) == nullptr);
}

TEST(manager_direct_halt_call_matches_status_routing) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Sell, 1000100, 10));
    m.halt(sym("AAPL"));
    const OrderBook* a = m.find(sym("AAPL"));
    CHECK(a != nullptr);
    CHECK(a->empty());
}

TEST(manager_halt_does_not_touch_counters) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    m.on_message(status("AAPL", 'H'));
    CHECK_EQ(m.updates_applied(), std::uint64_t(1));
    CHECK_EQ(m.trades_seen(), std::uint64_t(0));
}

TEST(manager_other_message_types_are_noops) {
    BookManager m;
    m.on_message(typed("AAPL", DeepMessageType::SystemEvent));
    m.on_message(typed("AAPL", DeepMessageType::SecurityDirectory));
    m.on_message(typed("AAPL", DeepMessageType::OperationalHalt));
    m.on_message(typed("AAPL", DeepMessageType::ShortSalePriceTest));
    m.on_message(typed("AAPL", DeepMessageType::SecurityEvent));
    m.on_message(typed("AAPL", DeepMessageType::OfficialPrice));
    m.on_message(typed("AAPL", DeepMessageType::TradeBreak));
    m.on_message(typed("AAPL", DeepMessageType::AuctionInformation));
    m.on_message(typed("AAPL", DeepMessageType::Unknown));
    CHECK_EQ(m.symbol_count(), std::size_t(0));
    CHECK_EQ(m.updates_applied(), std::uint64_t(0));
    CHECK_EQ(m.trades_seen(), std::uint64_t(0));
    CHECK_EQ(m.crossed_books_observed(), std::uint64_t(0));
}

TEST(manager_find_unknown_returns_nullptr) {
    BookManager m;
    CHECK(m.find(sym("AAPL")) == nullptr);
    const BookManager& cm = m;
    CHECK(cm.find(sym("AAPL")) == nullptr);
    CHECK_EQ(m.symbol_count(), std::size_t(0));
}

TEST(manager_book_for_creates_once) {
    BookManager m;
    OrderBook& a = m.book_for(sym("AAPL"));
    OrderBook& b = m.book_for(sym("AAPL"));
    CHECK(&a == &b);
    CHECK_EQ(m.symbol_count(), std::size_t(1));
}

TEST(manager_book_for_is_visible_to_find) {
    BookManager m;
    OrderBook& a = m.book_for(sym("AAPL"));
    a.apply(Side::Buy, 1000000, 5);
    OrderBook* f = m.find(sym("AAPL"));
    CHECK(f == &a);
    Level l;
    CHECK(f->best_bid(l));
    CHECK_EQ(l.size, std::uint32_t(5));
}

TEST(manager_symbol_count_tracks_distinct_symbols) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Buy, 1, 1));
    m.on_message(plu("MSFT", Side::Buy, 1, 1));
    m.on_message(plu("ZVZZT", Side::Buy, 1, 1));
    m.on_message(plu("AAPL", Side::Sell, 2, 1));
    CHECK_EQ(m.symbol_count(), std::size_t(3));
    CHECK_EQ(m.updates_applied(), std::uint64_t(4));
}

TEST(manager_symbols_is_sorted_by_wire_bytes) {
    BookManager m;
    m.on_message(plu("MSFT", Side::Buy, 1, 1));
    m.on_message(plu("AAPL", Side::Buy, 1, 1));
    m.on_message(plu("ZVZZT", Side::Buy, 1, 1));
    m.on_message(plu("IBM", Side::Buy, 1, 1));
    std::vector<Symbol> s = m.symbols();
    CHECK_EQ(s.size(), std::size_t(4));
    CHECK_EQ(s[0].str(), std::string("AAPL"));
    CHECK_EQ(s[1].str(), std::string("IBM"));
    CHECK_EQ(s[2].str(), std::string("MSFT"));
    CHECK_EQ(s[3].str(), std::string("ZVZZT"));
}

TEST(manager_symbols_order_is_insertion_independent) {
    BookManager m1;
    BookManager m2;
    const char* names[] = {"A", "AA", "AAA", "B", "BB", "C", "ZZZZZZZZ"};
    for (int i = 0; i < 7; ++i) m1.on_message(plu(names[i], Side::Buy, 1, 1));
    for (int i = 6; i >= 0; --i) m2.on_message(plu(names[i], Side::Buy, 1, 1));
    std::vector<Symbol> a = m1.symbols();
    std::vector<Symbol> b = m2.symbols();
    CHECK_EQ(a.size(), b.size());
    for (std::size_t i = 0; i < a.size(); ++i) CHECK_EQ(a[i].str(), b[i].str());
    CHECK_EQ(a[0].str(), std::string("A"));
    CHECK_EQ(a[6].str(), std::string("ZZZZZZZZ"));
}

TEST(manager_symbols_empty_when_no_books) {
    BookManager m;
    CHECK(m.symbols().empty());
}

TEST(manager_books_are_independent) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    m.on_message(plu("MSFT", Side::Buy, 2000000, 200));
    Level l;
    CHECK(m.find(sym("AAPL"))->best_bid(l));
    CHECK_EQ(l.price, Price(1000000));
    CHECK(m.find(sym("MSFT"))->best_bid(l));
    CHECK_EQ(l.price, Price(2000000));
}

TEST(manager_crossing_counted_per_symbol_book) {
    BookManager m;
    m.on_message(plu("AAPL", Side::Sell, 1000000, 1));
    m.on_message(plu("MSFT", Side::Buy, 1000000, 1));
    // Neither book is two-sided yet, so nothing is crossed.
    CHECK_EQ(m.crossed_books_observed(), std::uint64_t(0));
    m.on_message(plu("MSFT", Side::Sell, 999000, 1));
    CHECK_EQ(m.crossed_books_observed(), std::uint64_t(1));
}

// BookManager::absorb, the merge step a sharded replay ends with.

TEST(absorb_disjoint_moves_every_book_across) {
    BookManager a;
    BookManager b;
    a.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    b.on_message(plu("MSFT", Side::Buy, 2000000, 200));
    b.on_message(plu("ZVZZT", Side::Sell, 3000000, 300));

    CHECK(a.absorb(b));
    CHECK_EQ(a.symbol_count(), std::size_t(3));
    CHECK(a.find(sym("AAPL")) != nullptr);
    CHECK(a.find(sym("MSFT")) != nullptr);
    CHECK(a.find(sym("ZVZZT")) != nullptr);
}

TEST(absorb_disjoint_preserves_level_detail) {
    BookManager a;
    BookManager b;
    a.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    a.on_message(plu("AAPL", Side::Buy, 999000, 150));
    b.on_message(plu("MSFT", Side::Buy, 2000000, 200));
    b.on_message(plu("MSFT", Side::Sell, 2001000, 250));

    CHECK(a.absorb(b));

    const OrderBook* aapl = a.find(sym("AAPL"));
    CHECK(aapl != nullptr);
    CHECK_EQ(aapl->bid_levels(), std::size_t(2));
    Level l;
    CHECK(aapl->best_bid(l));
    CHECK_EQ(l.price, Price(1000000));
    CHECK_EQ(l.size, std::uint32_t(100));

    const OrderBook* msft = a.find(sym("MSFT"));
    CHECK(msft != nullptr);
    CHECK_EQ(msft->bid_levels(), std::size_t(1));
    CHECK_EQ(msft->ask_levels(), std::size_t(1));
    CHECK(msft->best_ask(l));
    CHECK_EQ(l.price, Price(2001000));
    CHECK_EQ(l.size, std::uint32_t(250));
}

TEST(absorb_sums_updates_applied) {
    BookManager a;
    BookManager b;
    a.on_message(plu("AAPL", Side::Buy, 1, 1));
    a.on_message(plu("AAPL", Side::Sell, 2, 1));
    b.on_message(plu("MSFT", Side::Buy, 1, 1));

    CHECK(a.absorb(b));
    CHECK_EQ(a.updates_applied(), std::uint64_t(3));
}

TEST(absorb_sums_trades_seen) {
    BookManager a;
    BookManager b;
    a.on_message(trade("AAPL", 1, 1));
    b.on_message(trade("MSFT", 1, 1));
    b.on_message(trade("MSFT", 1, 1));

    CHECK(a.absorb(b));
    CHECK_EQ(a.trades_seen(), std::uint64_t(3));
}

TEST(absorb_sums_crossed_observed) {
    BookManager a;
    BookManager b;
    a.on_message(plu("AAPL", Side::Sell, 1000000, 1));
    a.on_message(plu("AAPL", Side::Buy, 1000000, 1));
    b.on_message(plu("MSFT", Side::Sell, 1000000, 1));
    b.on_message(plu("MSFT", Side::Buy, 1001000, 1));

    CHECK_EQ(a.crossed_books_observed(), std::uint64_t(1));
    CHECK_EQ(b.crossed_books_observed(), std::uint64_t(1));
    CHECK(a.absorb(b));
    CHECK_EQ(a.crossed_books_observed(), std::uint64_t(2));
}

TEST(absorb_leaves_other_empty_on_success) {
    BookManager a;
    BookManager b;
    a.on_message(plu("AAPL", Side::Buy, 1, 1));
    b.on_message(plu("MSFT", Side::Buy, 1, 1));
    b.on_message(trade("MSFT", 1, 1));

    CHECK(a.absorb(b));
    CHECK_EQ(b.symbol_count(), std::size_t(0));
    CHECK(b.symbols().empty());
    CHECK_EQ(b.updates_applied(), std::uint64_t(0));
    CHECK_EQ(b.trades_seen(), std::uint64_t(0));
    CHECK_EQ(b.crossed_books_observed(), std::uint64_t(0));
    CHECK(b.find(sym("MSFT")) == nullptr);
}

TEST(absorb_overlapping_symbol_returns_false) {
    BookManager a;
    BookManager b;
    a.on_message(plu("AAPL", Side::Buy, 1, 1));
    b.on_message(plu("AAPL", Side::Buy, 2, 1));

    CHECK(!a.absorb(b));
}

TEST(absorb_overlapping_leaves_this_unchanged) {
    BookManager a;
    BookManager b;
    a.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    a.on_message(trade("AAPL", 1, 1));
    b.on_message(plu("AAPL", Side::Buy, 2000000, 200));
    b.on_message(plu("MSFT", Side::Buy, 2000000, 200));

    CHECK(!a.absorb(b));
    CHECK_EQ(a.symbol_count(), std::size_t(1));
    CHECK_EQ(a.updates_applied(), std::uint64_t(1));
    CHECK_EQ(a.trades_seen(), std::uint64_t(1));
    CHECK_EQ(a.crossed_books_observed(), std::uint64_t(0));
    CHECK(a.find(sym("MSFT")) == nullptr);

    Level l;
    CHECK(a.find(sym("AAPL"))->best_bid(l));
    CHECK_EQ(l.price, Price(1000000));
    CHECK_EQ(l.size, std::uint32_t(100));
}

TEST(absorb_overlapping_leaves_other_unchanged) {
    BookManager a;
    BookManager b;
    a.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    b.on_message(plu("AAPL", Side::Buy, 2000000, 200));
    b.on_message(plu("MSFT", Side::Sell, 3000000, 300));
    b.on_message(trade("MSFT", 1, 1));
    b.on_message(trade("MSFT", 1, 1));

    CHECK(!a.absorb(b));
    CHECK_EQ(b.symbol_count(), std::size_t(2));
    CHECK_EQ(b.updates_applied(), std::uint64_t(2));
    CHECK_EQ(b.trades_seen(), std::uint64_t(2));
    CHECK_EQ(b.crossed_books_observed(), std::uint64_t(0));

    Level l;
    CHECK(b.find(sym("AAPL"))->best_bid(l));
    CHECK_EQ(l.price, Price(2000000));
    CHECK_EQ(l.size, std::uint32_t(200));
    CHECK(b.find(sym("MSFT"))->best_ask(l));
    CHECK_EQ(l.price, Price(3000000));
    CHECK_EQ(l.size, std::uint32_t(300));
}

TEST(absorb_overlap_is_detected_when_only_one_of_many_collides) {
    BookManager a;
    BookManager b;
    const char* mine[] = {"AA", "BB", "CC", "DD"};
    for (int i = 0; i < 4; ++i) a.on_message(plu(mine[i], Side::Buy, 1, 1));
    const char* theirs[] = {"EE", "FF", "CC", "GG"};
    for (int i = 0; i < 4; ++i) b.on_message(plu(theirs[i], Side::Buy, 1, 1));

    CHECK(!a.absorb(b));
    CHECK_EQ(a.symbol_count(), std::size_t(4));
    CHECK_EQ(b.symbol_count(), std::size_t(4));
    CHECK(a.find(sym("EE")) == nullptr);
    CHECK(a.find(sym("GG")) == nullptr);
}

TEST(absorb_empty_into_populated_is_a_noop_that_succeeds) {
    BookManager a;
    BookManager empty;
    a.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    a.on_message(trade("AAPL", 1, 1));

    CHECK(a.absorb(empty));
    CHECK_EQ(a.symbol_count(), std::size_t(1));
    CHECK_EQ(a.updates_applied(), std::uint64_t(1));
    CHECK_EQ(a.trades_seen(), std::uint64_t(1));
    Level l;
    CHECK(a.find(sym("AAPL"))->best_bid(l));
    CHECK_EQ(l.price, Price(1000000));
}

TEST(absorb_populated_into_empty_takes_everything) {
    BookManager empty;
    BookManager b;
    b.on_message(plu("AAPL", Side::Buy, 1000000, 100));
    b.on_message(plu("MSFT", Side::Sell, 2000000, 200));
    b.on_message(trade("AAPL", 1, 7));

    CHECK(empty.absorb(b));
    CHECK_EQ(empty.symbol_count(), std::size_t(2));
    CHECK_EQ(empty.updates_applied(), std::uint64_t(2));
    CHECK_EQ(empty.trades_seen(), std::uint64_t(1));
    CHECK_EQ(b.symbol_count(), std::size_t(0));
}

TEST(absorb_empty_into_empty_succeeds) {
    BookManager a;
    BookManager b;
    CHECK(a.absorb(b));
    CHECK_EQ(a.symbol_count(), std::size_t(0));
    CHECK_EQ(b.symbol_count(), std::size_t(0));
    CHECK_EQ(a.updates_applied(), std::uint64_t(0));
}

TEST(absorb_of_several_managers_in_sequence_accumulates) {
    BookManager merged;
    const char* names[] = {"AA", "BB", "CC", "DD", "EE"};
    for (int i = 0; i < 5; ++i) {
        BookManager part;
        part.on_message(plu(names[i], Side::Buy, 1000000 + i, 10));
        part.on_message(trade(names[i], 1, 1));
        CHECK(merged.absorb(part));
    }
    CHECK_EQ(merged.symbol_count(), std::size_t(5));
    CHECK_EQ(merged.updates_applied(), std::uint64_t(5));
    CHECK_EQ(merged.trades_seen(), std::uint64_t(5));
}

TEST(absorb_result_symbols_are_still_sorted) {
    BookManager a;
    BookManager b;
    a.on_message(plu("MSFT", Side::Buy, 1, 1));
    a.on_message(plu("AAPL", Side::Buy, 1, 1));
    b.on_message(plu("ZVZZT", Side::Buy, 1, 1));
    b.on_message(plu("IBM", Side::Buy, 1, 1));

    CHECK(a.absorb(b));
    std::vector<Symbol> s = a.symbols();
    CHECK_EQ(s.size(), std::size_t(4));
    CHECK_EQ(s[0].str(), std::string("AAPL"));
    CHECK_EQ(s[1].str(), std::string("IBM"));
    CHECK_EQ(s[2].str(), std::string("MSFT"));
    CHECK_EQ(s[3].str(), std::string("ZVZZT"));
}

TEST(absorb_counters_only_move_on_success) {
    // Two attempts, the first blocked by an overlap and the second clean. Only
    // the second one may change the totals.
    BookManager a;
    a.on_message(plu("AAPL", Side::Buy, 1, 1));

    BookManager clash;
    clash.on_message(plu("AAPL", Side::Buy, 2, 1));
    CHECK(!a.absorb(clash));
    CHECK_EQ(a.updates_applied(), std::uint64_t(1));

    BookManager clean;
    clean.on_message(plu("MSFT", Side::Buy, 2, 1));
    CHECK(a.absorb(clean));
    CHECK_EQ(a.updates_applied(), std::uint64_t(2));
    CHECK_EQ(a.symbol_count(), std::size_t(2));
}

TEST(absorb_moved_book_survives_a_halt_of_the_source_symbol) {
    // A halt clears the book in place, so a merge that copied rather than moved
    // and kept the source alive would be caught here.
    BookManager a;
    BookManager b;
    b.on_message(plu("MSFT", Side::Buy, 1000000, 100));
    CHECK(a.absorb(b));
    b.on_message(status("MSFT", 'H'));

    const OrderBook* book = a.find(sym("MSFT"));
    CHECK(book != nullptr);
    CHECK_EQ(book->bid_levels(), std::size_t(1));
}
