// Per-symbol price-level order book built from DEEP price level updates.
#ifndef IEXFH_BOOK_HPP
#define IEXFH_BOOK_HPP

#include "iexfh/types.hpp"
#include "iexfh/deep.hpp"
#include <map>
#include <unordered_map>
#include <vector>

namespace iexfh {

struct Level {
    Price price = 0;
    std::uint32_t size = 0;
};

// One symbol's book. DEEP sends the absolute aggregate size resting at a price,
// so an update replaces a level rather than adding to it, and a size of zero
// removes the level entirely.
class OrderBook {
public:
    void apply(Side side, Price price, std::uint32_t size);

    bool best_bid(Level& out) const;
    bool best_ask(Level& out) const;

    // Spread in price units. False when either side is empty.
    bool spread(Price& out) const;
    // Midpoint, rounded down to the nearest price unit. False when either side is empty.
    bool midpoint(Price& out) const;

    // Top `depth` levels, best first. Fewer if the side is thinner than that.
    std::vector<Level> bids(std::size_t depth) const;
    std::vector<Level> asks(std::size_t depth) const;

    std::size_t bid_levels() const { return bids_.size(); }
    std::size_t ask_levels() const { return asks_.size(); }
    bool empty() const { return bids_.empty() && asks_.empty(); }

    // True when the best bid is at or above the best ask, which should never
    // happen on a correctly applied feed and is worth counting when it does.
    bool crossed() const;

    void clear();

private:
    std::map<Price, std::uint32_t, std::greater<Price>> bids_;
    std::map<Price, std::uint32_t> asks_;
};

// Books for every symbol seen on the feed, plus the counters a feed handler is
// expected to report.
class BookManager {
public:
    // Applies a decoded message. Non-book messages are counted and ignored.
    void on_message(const DeepMessage& msg);

    OrderBook* find(const Symbol& symbol);
    const OrderBook* find(const Symbol& symbol) const;
    OrderBook& book_for(const Symbol& symbol);

    std::size_t symbol_count() const { return books_.size(); }
    std::vector<Symbol> symbols() const;

    std::uint64_t updates_applied() const { return updates_applied_; }
    std::uint64_t trades_seen() const { return trades_seen_; }
    std::uint64_t crossed_books_observed() const { return crossed_observed_; }

    // Trading status 'H' halts a symbol; DEEP expects the book to be emptied.
    void halt(const Symbol& symbol);

    // Moves every symbol out of `other` and adds its counters to this one.
    // `other` is left empty.
    //
    // For merging the per-shard books after a sharded replay, where the symbol
    // hash guarantees no two shards hold the same symbol. If a symbol does turn
    // up in both, that is a routing bug rather than something to reconcile, so
    // this returns false and merges nothing rather than silently picking a
    // winner.
    bool absorb(BookManager& other);

private:
    std::unordered_map<Symbol, OrderBook, SymbolHash> books_;
    std::uint64_t updates_applied_ = 0;
    std::uint64_t trades_seen_ = 0;
    std::uint64_t crossed_observed_ = 0;
};

} // namespace iexfh

#endif
