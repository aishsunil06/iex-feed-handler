#include "iexfh/book.hpp"

#include <algorithm>
#include <cstring>
#include <functional>
#include <utility>

namespace iexfh {

namespace {

// Floor division by two. Plain `/` truncates toward zero, which would make the
// midpoint of a negative crossed book round the wrong way and stop being
// monotonic in the inputs.
Price floor_half(Price sum) {
    Price q = sum / 2;
    if (sum % 2 != 0 && sum < 0) --q;
    return q;
}

template <typename MapT>
std::vector<Level> top_levels(const MapT& side, std::size_t depth) {
    std::vector<Level> out;
    if (depth == 0) return out;
    out.reserve(std::min(depth, side.size()));
    for (const auto& kv : side) {
        if (out.size() == depth) break;
        out.push_back(Level{kv.first, kv.second});
    }
    return out;
}

} // namespace

void OrderBook::apply(Side side, Price price, std::uint32_t size) {
    if (side == Side::Buy) {
        if (size == 0) {
            // A removal for a level we never saw is normal when we joined the
            // session mid-stream, so erase() missing it is not an error.
            bids_.erase(price);
        } else {
            bids_[price] = size;
        }
    } else {
        if (size == 0) {
            asks_.erase(price);
        } else {
            asks_[price] = size;
        }
    }
}

bool OrderBook::best_bid(Level& out) const {
    if (bids_.empty()) return false;
    // bids_ is ordered by std::greater, so begin() is the highest price.
    out.price = bids_.begin()->first;
    out.size = bids_.begin()->second;
    return true;
}

bool OrderBook::best_ask(Level& out) const {
    if (asks_.empty()) return false;
    out.price = asks_.begin()->first;
    out.size = asks_.begin()->second;
    return true;
}

bool OrderBook::spread(Price& out) const {
    if (bids_.empty() || asks_.empty()) return false;
    // Reported signed on purpose: a crossed book has a negative spread and
    // hiding that would hide the anomaly.
    out = asks_.begin()->first - bids_.begin()->first;
    return true;
}

bool OrderBook::midpoint(Price& out) const {
    if (bids_.empty() || asks_.empty()) return false;
    out = floor_half(bids_.begin()->first + asks_.begin()->first);
    return true;
}

std::vector<Level> OrderBook::bids(std::size_t depth) const {
    return top_levels(bids_, depth);
}

std::vector<Level> OrderBook::asks(std::size_t depth) const {
    return top_levels(asks_, depth);
}

bool OrderBook::crossed() const {
    if (bids_.empty() || asks_.empty()) return false;
    // "At or above": a locked book (bid == ask) counts as crossed.
    return bids_.begin()->first >= asks_.begin()->first;
}

void OrderBook::clear() {
    bids_.clear();
    asks_.clear();
}

void BookManager::on_message(const DeepMessage& msg) {
    switch (msg.type) {
        case DeepMessageType::PriceLevelUpdate: {
            OrderBook& book = book_for(msg.symbol);
            book.apply(msg.side, msg.price, msg.size);
            ++updates_applied_;
            if (book.crossed()) {
                // Count the anomaly and leave the book alone. Repairing it would
                // mean inventing levels the exchange never sent.
                ++crossed_observed_;
            }
            break;
        }
        case DeepMessageType::TradeReport:
            // A trade does not touch the book. DEEP sends the matching price
            // level updates as separate messages, so consuming size here would
            // double-count the fill.
            ++trades_seen_;
            break;
        case DeepMessageType::TradingStatus:
            if (msg.code == 'H') halt(msg.symbol);
            break;
        default:
            break;
    }
}

OrderBook* BookManager::find(const Symbol& symbol) {
    auto it = books_.find(symbol);
    return it == books_.end() ? nullptr : &it->second;
}

const OrderBook* BookManager::find(const Symbol& symbol) const {
    auto it = books_.find(symbol);
    return it == books_.end() ? nullptr : &it->second;
}

OrderBook& BookManager::book_for(const Symbol& symbol) {
    return books_[symbol];
}

std::vector<Symbol> BookManager::symbols() const {
    std::vector<Symbol> out;
    out.reserve(books_.size());
    for (const auto& kv : books_) out.push_back(kv.first);
    // The header leaves the order unspecified and the underlying container is a
    // hash map, so sort by the 8 wire bytes to keep program output identical
    // across runs and across libstdc++ versions.
    std::sort(out.begin(), out.end(), [](const Symbol& a, const Symbol& b) {
        return std::memcmp(a.bytes, b.bytes, 8) < 0;
    });
    return out;
}

bool BookManager::absorb(BookManager& other) {
    if (&other == this) return true;

    // Check every symbol before moving anything. A symbol in both managers
    // means the shard routing sent one symbol to two threads, so the two books
    // are each missing half the updates and neither is the right answer.
    // Bailing out with both managers untouched keeps that bug visible instead
    // of producing a book that looks plausible.
    for (const auto& kv : other.books_) {
        if (books_.find(kv.first) != books_.end()) return false;
    }

    for (auto& kv : other.books_) {
        books_.emplace(kv.first, std::move(kv.second));
    }
    updates_applied_ += other.updates_applied_;
    trades_seen_ += other.trades_seen_;
    crossed_observed_ += other.crossed_observed_;

    other.books_.clear();
    other.updates_applied_ = 0;
    other.trades_seen_ = 0;
    other.crossed_observed_ = 0;
    return true;
}

void BookManager::halt(const Symbol& symbol) {
    // Deliberately does not create a book: a halt for a symbol we never quoted
    // should not grow the symbol table.
    auto it = books_.find(symbol);
    if (it != books_.end()) it->second.clear();
}

} // namespace iexfh
