#include "iexfh/pipeline.hpp"
#include "iexfh/book.hpp"
#include "iexfh/deep.hpp"
#include "iexfh/iextp.hpp"
#include "framework.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <thread>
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

// Symbols go on the wire as exactly 8 bytes, space padded.
void put_symbol(Bytes& b, const char* text) {
    for (int i = 0; i < 8; ++i) {
        const char c = (text && text[i] != '\0') ? text[i] : ' ';
        put_u8(b, static_cast<std::uint8_t>(c));
        if (text && text[i] == '\0') {
            for (int j = i + 1; j < 8; ++j) put_u8(b, ' ');
            return;
        }
    }
}

// The 40-byte IEX-TP segment header, written in wire order.
Bytes header(std::uint16_t payload_length, std::uint16_t message_count,
             std::int64_t first_seq = 1) {
    Bytes b;
    put_u8(b, 1);                // offset 0: version
    put_u8(b, 0);                // offset 1: reserved
    put_u16(b, 0x8004);          // offset 2: protocol id
    put_u32(b, 1);               // offset 4: channel id
    put_u32(b, 0x11223344u);     // offset 8: session id
    put_u16(b, payload_length);  // offset 12
    put_u16(b, message_count);   // offset 14
    put_i64(b, 0);               // offset 16: stream offset
    put_i64(b, first_seq);       // offset 24
    put_i64(b, 1609459200000000000LL);  // offset 32: send time
    return b;
}

// DEEP Price Level Update, 30 bytes.
Bytes plu(Side side, const char* symbol, std::uint32_t size, Price price,
          Timestamp ts = 1000) {
    Bytes m;
    put_u8(m, side == Side::Buy ? static_cast<std::uint8_t>('8')
                                : static_cast<std::uint8_t>('5'));
    put_u8(m, 1);  // event flags: book is in a valid state
    put_i64(m, ts);
    put_symbol(m, symbol);
    put_u32(m, size);
    put_i64(m, price);
    return m;
}

// DEEP Trade Report, 38 bytes.
Bytes trade(const char* symbol, std::uint32_t size, Price price,
            std::int64_t trade_id, Timestamp ts = 1000) {
    Bytes m;
    put_u8(m, static_cast<std::uint8_t>('T'));
    put_u8(m, 0);
    put_i64(m, ts);
    put_symbol(m, symbol);
    put_u32(m, size);
    put_i64(m, price);
    put_i64(m, trade_id);
    return m;
}

// Wraps message bodies in their length prefixes and puts a matching header in
// front, so the segment is well formed by construction.
Bytes segment(const std::vector<Bytes>& messages, std::int64_t first_seq = 1) {
    Bytes payload;
    for (const Bytes& m : messages) {
        put_u16(payload, static_cast<std::uint16_t>(m.size()));
        payload.insert(payload.end(), m.begin(), m.end());
    }
    Bytes out = header(static_cast<std::uint16_t>(payload.size()),
                       static_cast<std::uint16_t>(messages.size()), first_seq);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

// A deterministic corpus across several symbols, with trades and repeated
// updates to the same levels so the book state actually depends on order.
std::vector<Bytes> corpus(int segment_count) {
    static const char* symbols[] = {"ZVZZT", "AAPL", "MSFT", "SPY"};
    std::vector<Bytes> out;
    out.reserve(static_cast<std::size_t>(segment_count));
    for (int i = 0; i < segment_count; ++i) {
        const char* sym = symbols[i % 4];
        const Price base = 100 * kPriceScale + i * 25;
        std::vector<Bytes> msgs;
        msgs.push_back(plu(Side::Buy, sym, 100u + static_cast<std::uint32_t>(i),
                           base - kPriceScale, 1000 + i));
        msgs.push_back(plu(Side::Sell, sym, 200u + static_cast<std::uint32_t>(i),
                           base + kPriceScale, 1001 + i));
        if (i % 3 == 0) {
            msgs.push_back(trade(sym, 50u, base, 7000 + i, 1002 + i));
        }
        if (i % 5 == 0) {
            // Size zero removes the level, so some segments shrink the book.
            msgs.push_back(plu(Side::Buy, sym, 0u, base - 2 * kPriceScale,
                               1003 + i));
        }
        out.push_back(segment(msgs, 1 + i * 4));
    }
    return out;
}

// The single-threaded reference path: the same decode the consumer thread does,
// in the same order, with no queue in between.
std::uint64_t decode_single_threaded(const std::vector<Bytes>& segments,
                                     int repeat, BookManager& books) {
    std::uint64_t messages = 0;
    for (int pass = 0; pass < repeat; ++pass) {
        for (const Bytes& seg : segments) {
            for_each_message(ByteView{seg.data(), seg.size()},
                             [&](ByteView body) {
                                 const DeepDecodeResult r =
                                     decode_deep_message(body);
                                 if (!r.ok()) return;
                                 books.on_message(r.message);
                                 ++messages;
                             });
        }
    }
    return messages;
}

std::vector<Symbol> sorted_symbols(const BookManager& books) {
    std::vector<Symbol> out = books.symbols();
    std::sort(out.begin(), out.end(), [](const Symbol& a, const Symbol& b) {
        return std::memcmp(a.bytes, b.bytes, 8) < 0;
    });
    return out;
}

// Returns true when the two managers hold the same books down to every top of
// book price, size, and level count. A bool rather than a pile of CHECKs so the
// caller can assert it in one place.
bool same_books(const BookManager& a, const BookManager& b) {
    if (a.symbol_count() != b.symbol_count()) return false;
    if (a.updates_applied() != b.updates_applied()) return false;
    if (a.trades_seen() != b.trades_seen()) return false;

    const std::vector<Symbol> sa = sorted_symbols(a);
    const std::vector<Symbol> sb = sorted_symbols(b);
    if (sa.size() != sb.size()) return false;
    for (std::size_t i = 0; i < sa.size(); ++i) {
        if (sa[i] != sb[i]) return false;
    }

    for (const Symbol& s : sa) {
        const OrderBook* ba = a.find(s);
        const OrderBook* bb = b.find(s);
        if (ba == nullptr || bb == nullptr) return false;
        if (ba->bid_levels() != bb->bid_levels()) return false;
        if (ba->ask_levels() != bb->ask_levels()) return false;

        Level la, lb;
        const bool ha = ba->best_bid(la);
        const bool hb = bb->best_bid(lb);
        if (ha != hb) return false;
        if (ha && (la.price != lb.price || la.size != lb.size)) return false;

        const bool aa = ba->best_ask(la);
        const bool ab = bb->best_ask(lb);
        if (aa != ab) return false;
        if (aa && (la.price != lb.price || la.size != lb.size)) return false;
    }
    return true;
}

} // namespace

// Ring buffer, single threaded.

TEST(ring_fresh_ring_is_empty) {
    SpscRing<int> ring(8);
    CHECK(ring.empty());
}

TEST(ring_capacity_for_exact_power_of_two) {
    // One slot is always left empty, so a 64-slot array holds 63 items.
    SpscRing<int> ring(64);
    CHECK_EQ(ring.capacity(), static_cast<std::size_t>(63));
}

TEST(ring_capacity_rounds_non_power_of_two_up) {
    SpscRing<int> ring(100);
    CHECK_EQ(ring.capacity(), static_cast<std::size_t>(127));
}

TEST(ring_capacity_request_of_zero_still_works) {
    SpscRing<int> ring(0);
    CHECK(ring.capacity() >= 1);
    CHECK(ring.try_push(42));
    int out = 0;
    CHECK(ring.try_pop(out));
    CHECK_EQ(out, 42);
}

TEST(ring_capacity_request_of_one_still_works) {
    SpscRing<int> ring(1);
    CHECK(ring.capacity() >= 1);
    CHECK(ring.try_push(7));
    int out = 0;
    CHECK(ring.try_pop(out));
    CHECK_EQ(out, 7);
}

TEST(ring_push_then_pop_returns_the_same_value) {
    SpscRing<int> ring(4);
    CHECK(ring.try_push(1234));
    int out = 0;
    CHECK(ring.try_pop(out));
    CHECK_EQ(out, 1234);
    CHECK(ring.empty());
}

TEST(ring_preserves_fifo_order) {
    SpscRing<int> ring(8);
    for (int i = 0; i < 7; ++i) CHECK(ring.try_push(i * 3));
    for (int i = 0; i < 7; ++i) {
        int out = -1;
        CHECK(ring.try_pop(out));
        CHECK_EQ(out, i * 3);
    }
    CHECK(ring.empty());
}

TEST(ring_push_past_capacity_returns_false) {
    SpscRing<int> ring(8);
    const std::size_t cap = ring.capacity();
    for (std::size_t i = 0; i < cap; ++i) {
        CHECK(ring.try_push(static_cast<int>(i)));
    }
    CHECK(!ring.try_push(999));
    CHECK(!ring.try_push(999));
}

TEST(ring_pop_one_then_push_succeeds) {
    SpscRing<int> ring(8);
    const std::size_t cap = ring.capacity();
    for (std::size_t i = 0; i < cap; ++i) {
        CHECK(ring.try_push(static_cast<int>(i)));
    }
    CHECK(!ring.try_push(100));
    int out = -1;
    CHECK(ring.try_pop(out));
    CHECK_EQ(out, 0);
    CHECK(ring.try_push(100));
    CHECK(!ring.try_push(101));
}

TEST(ring_pop_on_empty_leaves_out_untouched) {
    SpscRing<int> ring(4);
    int out = 555;
    CHECK(!ring.try_pop(out));
    CHECK_EQ(out, 555);
}

TEST(ring_pop_on_drained_ring_leaves_out_untouched) {
    SpscRing<int> ring(4);
    CHECK(ring.try_push(9));
    int out = 0;
    CHECK(ring.try_pop(out));
    CHECK_EQ(out, 9);
    out = 777;
    CHECK(!ring.try_pop(out));
    CHECK_EQ(out, 777);
}

TEST(ring_wraps_many_times_in_order) {
    SpscRing<int> ring(4);
    // Many more round trips than there are slots, so an index that wraps
    // wrong shows up as a wrong value rather than as silence.
    for (int i = 0; i < 200; ++i) {
        CHECK(ring.try_push(i));
        int out = -1;
        CHECK(ring.try_pop(out));
        CHECK_EQ(out, i);
    }
    CHECK(ring.empty());
}

TEST(ring_wraps_in_batches_in_order) {
    SpscRing<int> ring(4);
    const std::size_t cap = ring.capacity();
    int next = 0;
    for (int round = 0; round < 40; ++round) {
        for (std::size_t i = 0; i < cap; ++i) CHECK(ring.try_push(next++));
        for (std::size_t i = 0; i < cap; ++i) {
            int out = -1;
            CHECK(ring.try_pop(out));
            CHECK_EQ(out, static_cast<int>(next - static_cast<int>(cap - i)));
        }
    }
}

TEST(ring_empty_tracks_contents) {
    SpscRing<int> ring(8);
    CHECK(ring.empty());
    CHECK(ring.try_push(1));
    CHECK(!ring.empty());
    CHECK(ring.try_push(2));
    CHECK(!ring.empty());
    int out = 0;
    CHECK(ring.try_pop(out));
    CHECK(!ring.empty());
    CHECK(ring.try_pop(out));
    CHECK(ring.empty());
}

TEST(ring_refills_after_a_full_drain) {
    SpscRing<int> ring(8);
    const std::size_t cap = ring.capacity();
    for (int round = 0; round < 5; ++round) {
        for (std::size_t i = 0; i < cap; ++i) {
            CHECK(ring.try_push(static_cast<int>(i) + round));
        }
        CHECK(!ring.try_push(0));
        for (std::size_t i = 0; i < cap; ++i) {
            int out = -1;
            CHECK(ring.try_pop(out));
            CHECK_EQ(out, static_cast<int>(i) + round);
        }
        CHECK(ring.empty());
    }
}

// Ring buffer, two threads. Every assertion here is on a total or on final
// state, never on an interleaving, so the result does not depend on which
// thread wins a race.

namespace {

// Pushes 0..count-1 on one thread while the other pops them, spinning on both
// the full and the empty path. Returns true when every value arrived exactly
// once and in order.
bool round_trip_in_order(std::size_t ring_capacity, int count,
                         int consumer_work) {
    SpscRing<int> ring(ring_capacity);

    std::thread producer([&] {
        for (int i = 0; i < count; ++i) {
            while (!ring.try_push(i)) std::this_thread::yield();
        }
    });

    int received = 0;
    int checksum_mismatch = 0;
    for (int expected = 0; expected < count; ++expected) {
        int out = -1;
        while (!ring.try_pop(out)) std::this_thread::yield();
        if (out != expected) ++checksum_mismatch;
        ++received;
        for (int w = 0; w < consumer_work; ++w) {
            // A tiny bit of work per item, so the producer finds the ring full
            // instead of the consumer always being ahead.
            volatile int sink = w * received;
            (void)sink;
        }
    }

    producer.join();
    if (received != count) return false;
    if (checksum_mismatch != 0) return false;
    return ring.empty();
}

} // namespace

TEST(ring_threaded_transfers_every_value_in_order) {
    CHECK(round_trip_in_order(64, 200000, 0));
}

TEST(ring_threaded_capacity_two_transfers_every_value) {
    // The smallest ring, so the full and empty paths are hit on nearly every
    // item.
    CHECK(round_trip_in_order(2, 200000, 0));
}

TEST(ring_threaded_slow_consumer_still_transfers_everything) {
    CHECK(round_trip_in_order(8, 20000, 24));
}

TEST(ring_threaded_small_batches_stay_in_order) {
    CHECK(round_trip_in_order(4, 50000, 0));
    CHECK(round_trip_in_order(16, 50000, 2));
}

TEST(ring_threaded_is_empty_after_the_last_pop) {
    SpscRing<int> ring(2);
    std::thread producer([&] {
        for (int i = 0; i < 1000; ++i) {
            while (!ring.try_push(i)) std::this_thread::yield();
        }
    });
    for (int i = 0; i < 1000; ++i) {
        int out = -1;
        while (!ring.try_pop(out)) std::this_thread::yield();
        CHECK_EQ(out, i);
    }
    producer.join();
    CHECK(ring.empty());
    int out = 0;
    CHECK(!ring.try_pop(out));
}

// Threaded replay.

TEST(replay_matches_single_threaded_decode) {
    const std::vector<Bytes> segs = corpus(64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager threaded;
    const PipelineStats stats = run_threaded_replay(segs, 1, 16, false, threaded);

    CHECK_EQ(stats.messages, reference_messages);
    CHECK_EQ(threaded.symbol_count(), reference.symbol_count());
    CHECK_EQ(threaded.updates_applied(), reference.updates_applied());
    CHECK_EQ(threaded.trades_seen(), reference.trades_seen());
    CHECK(same_books(reference, threaded));
}

TEST(replay_matches_single_threaded_decode_at_capacity_two) {
    const std::vector<Bytes> segs = corpus(64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager threaded;
    const PipelineStats stats = run_threaded_replay(segs, 1, 2, false, threaded);

    CHECK_EQ(stats.messages, reference_messages);
    CHECK(same_books(reference, threaded));
}

TEST(replay_equivalence_holds_at_every_ring_capacity) {
    const std::vector<Bytes> segs = corpus(40);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    const std::size_t capacities[] = {2, 3, 4, 8, 64, 1024};
    for (std::size_t cap : capacities) {
        BookManager threaded;
        const PipelineStats stats =
            run_threaded_replay(segs, 1, cap, false, threaded);
        CHECK_EQ(stats.messages, reference_messages);
        CHECK_EQ(stats.segments_decoded,
                 static_cast<std::uint64_t>(segs.size()));
        CHECK(same_books(reference, threaded));
    }
}

TEST(replay_equivalence_holds_with_repeat_and_a_tiny_ring) {
    const std::vector<Bytes> segs = corpus(24);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 3, reference);

    BookManager threaded;
    const PipelineStats stats = run_threaded_replay(segs, 3, 2, false, threaded);

    CHECK_EQ(stats.messages, reference_messages);
    CHECK(same_books(reference, threaded));
}

TEST(replay_decodes_the_last_segments_pushed) {
    // Far more segments than slots, so the producer is still pushing while the
    // consumer drains. A consumer that reads producer_done after a failed pop
    // instead of before loses whatever was pushed in between, which is always
    // the tail of the run. That race is narrow, so run the whole replay many
    // times, because a single trial is unlikely to land on the bad schedule.
    const std::vector<Bytes> segs = corpus(120);
    const std::uint64_t expected = static_cast<std::uint64_t>(segs.size());
    for (int trial = 0; trial < 200; ++trial) {
        BookManager books;
        const PipelineStats stats =
            run_threaded_replay(segs, 1, 2, false, books);
        CHECK_EQ(stats.segments_queued, expected);
        CHECK_EQ(stats.segments_decoded, expected);
    }
}

TEST(replay_drains_the_ring_when_the_consumer_outruns_the_producer) {
    // Segments with no messages at all, so the consumer costs nothing per item
    // and spends the run waiting on an empty ring. That is the schedule where
    // the order of the producer_done read and the final pop decides whether the
    // tail arrives, so this is where a wrong order shows up.
    std::vector<Bytes> segs(400, segment({}));
    const std::uint64_t expected = static_cast<std::uint64_t>(segs.size());
    for (int trial = 0; trial < 2500; ++trial) {
        BookManager books;
        const PipelineStats stats =
            run_threaded_replay(segs, 1, 2, true, books);
        CHECK_EQ(stats.segments_queued, expected);
        CHECK_EQ(stats.segments_decoded, expected);
        CHECK_EQ(stats.handoff.count(), expected);
    }
}

TEST(replay_message_total_survives_repeated_tiny_ring_runs) {
    // Same termination invariant seen from the message side: a dropped tail
    // segment shows up as a short message count.
    const std::vector<Bytes> segs = corpus(60);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    for (int trial = 0; trial < 200; ++trial) {
        BookManager books;
        const PipelineStats stats =
            run_threaded_replay(segs, 1, 2, false, books);
        CHECK_EQ(stats.messages, reference_messages);
        CHECK(same_books(reference, books));
    }
}

TEST(replay_decodes_every_segment_across_repeats) {
    const std::vector<Bytes> segs = corpus(37);
    for (int repeat = 1; repeat <= 4; ++repeat) {
        BookManager books;
        const PipelineStats stats =
            run_threaded_replay(segs, repeat, 2, false, books);
        const std::uint64_t expected =
            static_cast<std::uint64_t>(segs.size()) *
            static_cast<std::uint64_t>(repeat);
        CHECK_EQ(stats.segments_queued, expected);
        CHECK_EQ(stats.segments_decoded, expected);
    }
}

TEST(replay_repeat_multiplies_messages) {
    const std::vector<Bytes> segs = corpus(16);

    BookManager one_books;
    const PipelineStats one = run_threaded_replay(segs, 1, 16, false, one_books);
    BookManager four_books;
    const PipelineStats four =
        run_threaded_replay(segs, 4, 16, false, four_books);

    CHECK(one.messages > 0);
    CHECK_EQ(four.messages, one.messages * 4);
    CHECK_EQ(four.segments_queued, one.segments_queued * 4);
    CHECK_EQ(four.segments_decoded, one.segments_decoded * 4);
}

TEST(replay_repeat_of_zero_queues_nothing) {
    const std::vector<Bytes> segs = corpus(8);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 0, 16, false, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(0));
}

TEST(replay_negative_repeat_queues_nothing) {
    const std::vector<Bytes> segs = corpus(8);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, -3, 16, false, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(replay_empty_segment_list_returns_zeroed_stats) {
    const std::vector<Bytes> segs;
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 5, 16, true, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.handoff.count(), static_cast<std::uint64_t>(0));
    CHECK(stats.wall_nanos >= 0);
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(0));
}

TEST(replay_single_segment_counts_its_messages) {
    std::vector<Bytes> segs;
    segs.push_back(segment({plu(Side::Buy, "ZVZZT", 100u, 99 * kPriceScale),
                            plu(Side::Sell, "ZVZZT", 200u, 101 * kPriceScale),
                            trade("ZVZZT", 50u, 100 * kPriceScale, 1)}));
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 4, false, books);

    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(3));
    CHECK_EQ(books.updates_applied(), static_cast<std::uint64_t>(2));
    CHECK_EQ(books.trades_seen(), static_cast<std::uint64_t>(1));
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(1));
}

TEST(replay_applies_updates_in_wire_order) {
    // Three updates to the same bid level. Only the last one should survive,
    // which only holds if the queue preserved order.
    std::vector<Bytes> segs;
    segs.push_back(segment({plu(Side::Buy, "AAPL", 100u, 50 * kPriceScale)}));
    segs.push_back(segment({plu(Side::Buy, "AAPL", 200u, 50 * kPriceScale)}, 5));
    segs.push_back(segment({plu(Side::Buy, "AAPL", 300u, 50 * kPriceScale)}, 9));

    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 2, false, books);
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(3));

    const OrderBook* book = books.find(Symbol::from_text("AAPL"));
    CHECK(book != nullptr);
    Level best;
    CHECK(book->best_bid(best));
    CHECK_EQ(best.size, static_cast<std::uint32_t>(300));
    CHECK_EQ(best.price, 50 * kPriceScale);
    CHECK_EQ(book->bid_levels(), static_cast<std::size_t>(1));
}

TEST(replay_heartbeat_segment_decodes_with_no_messages) {
    std::vector<Bytes> segs;
    segs.push_back(segment({}));
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 4, false, books);
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(1));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(replay_short_segment_terminates_and_is_counted) {
    // 39 bytes is one short of a header, so there is nothing to walk.
    Bytes runt(39, 0u);
    std::vector<Bytes> segs;
    segs.push_back(runt);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 4, false, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(1));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(1));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(replay_message_length_past_the_payload_terminates) {
    // A message block that claims 100 bytes inside a 12-byte payload.
    Bytes payload;
    put_u16(payload, 100);
    for (int i = 0; i < 10; ++i) put_u8(payload, 0xAAu);
    Bytes bad = header(static_cast<std::uint16_t>(payload.size()), 1);
    bad.insert(bad.end(), payload.begin(), payload.end());

    std::vector<Bytes> segs;
    segs.push_back(bad);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 4, false, books);
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(1));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(replay_decodes_good_segments_around_malformed_ones) {
    const Bytes good =
        segment({plu(Side::Buy, "MSFT", 100u, 42 * kPriceScale),
                 plu(Side::Sell, "MSFT", 100u, 43 * kPriceScale)});

    Bytes overrun_payload;
    put_u16(overrun_payload, 500);
    for (int i = 0; i < 6; ++i) put_u8(overrun_payload, 0x11u);
    Bytes overrun =
        header(static_cast<std::uint16_t>(overrun_payload.size()), 1);
    overrun.insert(overrun.end(), overrun_payload.begin(),
                   overrun_payload.end());

    std::vector<Bytes> segs;
    for (int i = 0; i < 20; ++i) {
        segs.push_back(good);
        segs.push_back(Bytes(39, 0u));
        segs.push_back(overrun);
    }

    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 2, false, books);

    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(segs.size()));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(segs.size()));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(40));
    CHECK_EQ(books.updates_applied(), static_cast<std::uint64_t>(40));
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(1));
}

TEST(replay_malformed_mix_matches_single_threaded_decode) {
    std::vector<Bytes> segs = corpus(12);
    segs.push_back(Bytes(39, 0u));
    segs.push_back(segment({}));
    std::vector<Bytes> more = corpus(9);
    segs.insert(segs.end(), more.begin(), more.end());

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 2, reference);

    BookManager threaded;
    const PipelineStats stats = run_threaded_replay(segs, 2, 2, false, threaded);

    CHECK_EQ(stats.messages, reference_messages);
    CHECK(same_books(reference, threaded));
}

TEST(replay_without_handoff_measurement_leaves_the_histogram_empty) {
    const std::vector<Bytes> segs = corpus(32);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 8, false, books);
    CHECK_EQ(stats.handoff.count(), static_cast<std::uint64_t>(0));
    CHECK(stats.segments_decoded > 0);
}

TEST(replay_with_handoff_measurement_records_every_segment) {
    const std::vector<Bytes> segs = corpus(32);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 8, true, books);
    CHECK_EQ(stats.handoff.count(), stats.segments_decoded);
    CHECK_EQ(stats.handoff.count(), static_cast<std::uint64_t>(segs.size()));
}

TEST(replay_handoff_percentiles_are_non_negative) {
    const std::vector<Bytes> segs = corpus(40);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 2, 4, true, books);
    CHECK(stats.handoff.count() > 0);
    CHECK(stats.handoff.percentile(0.5) >= 0);
    CHECK(stats.handoff.percentile(0.99) >= 0);
    CHECK(stats.handoff.min() >= 0);
    CHECK(stats.handoff.max() >= stats.handoff.min());
}

TEST(replay_handoff_measurement_does_not_change_the_books) {
    const std::vector<Bytes> segs = corpus(28);

    BookManager without;
    const PipelineStats a = run_threaded_replay(segs, 1, 8, false, without);
    BookManager with;
    const PipelineStats b = run_threaded_replay(segs, 1, 8, true, with);

    CHECK_EQ(a.messages, b.messages);
    CHECK(same_books(without, with));
}

TEST(replay_reports_a_non_negative_wall_time) {
    const std::vector<Bytes> segs = corpus(16);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 1, 8, false, books);
    CHECK(stats.wall_nanos >= 0);
}

TEST(replay_stall_counts_are_consistent_with_the_run) {
    // Stalls depend on the schedule, so the only safe assertions are that they
    // stay sane: a run that queued nothing cannot have stalled on a full ring.
    const std::vector<Bytes> segs;
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 3, 4, false, books);
    CHECK_EQ(stats.producer_stalls, static_cast<std::uint64_t>(0));
}

TEST(pipeline_stats_rate_is_zero_for_a_zero_duration_run) {
    PipelineStats stats;
    stats.messages = 1000;
    stats.wall_nanos = 0;
    CHECK_EQ(stats.messages_per_second(), 0.0);

    stats.wall_nanos = -5;
    CHECK_EQ(stats.messages_per_second(), 0.0);
}

TEST(pipeline_stats_rate_divides_messages_by_seconds) {
    PipelineStats stats;
    stats.messages = 2500;
    stats.wall_nanos = 500000000LL;  // half a second
    CHECK_EQ(stats.messages_per_second(), 5000.0);
}

TEST(pipeline_stats_rate_is_zero_with_no_messages) {
    PipelineStats stats;
    stats.wall_nanos = 1000000000LL;
    CHECK_EQ(stats.messages_per_second(), 0.0);
}

TEST(replay_rate_is_positive_for_a_real_run) {
    const std::vector<Bytes> segs = corpus(64);
    BookManager books;
    const PipelineStats stats = run_threaded_replay(segs, 4, 16, false, books);
    CHECK(stats.messages > 0);
    if (stats.wall_nanos > 0) {
        CHECK(stats.messages_per_second() > 0.0);
    } else {
        CHECK_EQ(stats.messages_per_second(), 0.0);
    }
}

// Batched and sharded replay.

namespace {

// Six characters of a generated ticker, space padded to 8 on the wire. Built
// digit by digit so the corpus does not depend on snprintf's locale handling.
std::string symbol_name(int index) {
    static const char digits[] = "0123456789";
    std::string s = "SY";
    s += digits[(index / 1000) % 10];
    s += digits[(index / 100) % 10];
    s += digits[(index / 10) % 10];
    s += digits[index % 10];
    return s;
}

// DEEP System Event, 10 bytes and no symbol, so it is the message that has to
// land on shard 0.
Bytes sysev(char code, Timestamp ts = 1000) {
    Bytes m;
    put_u8(m, static_cast<std::uint8_t>('S'));
    put_u8(m, static_cast<std::uint8_t>(code));
    put_i64(m, ts);
    return m;
}

// DEEP Trading Status, 22 bytes. Status 'H' empties the symbol's book, which is
// the one message type whose effect depends on what came before it, so the
// equivalence tests want it in the corpus.
Bytes status(const char* symbol, char code, Timestamp ts = 1000) {
    Bytes m;
    put_u8(m, static_cast<std::uint8_t>('H'));
    put_u8(m, static_cast<std::uint8_t>(code));
    put_i64(m, ts);
    put_symbol(m, symbol);
    for (int i = 0; i < 4; ++i) put_u8(m, static_cast<std::uint8_t>(' '));
    return m;
}

// Like corpus(), but across `symbol_count` generated tickers so a sharded run
// actually has something to spread over, and with halts and system events mixed
// in so order within a symbol matters.
std::vector<Bytes> wide_corpus(int segment_count, int symbol_count) {
    std::vector<Bytes> out;
    out.reserve(static_cast<std::size_t>(segment_count));
    for (int i = 0; i < segment_count; ++i) {
        const std::string name = symbol_name(i % symbol_count);
        const char* s = name.c_str();
        const Price base = 100 * kPriceScale + i * 13;
        std::vector<Bytes> msgs;
        msgs.push_back(plu(Side::Buy, s, static_cast<std::uint32_t>(100 + i),
                           base - kPriceScale, 1000 + i));
        msgs.push_back(plu(Side::Sell, s, static_cast<std::uint32_t>(200 + i),
                           base + kPriceScale, 1001 + i));
        msgs.push_back(plu(Side::Buy, s, static_cast<std::uint32_t>(300 + i),
                           base - 2 * kPriceScale, 1002 + i));
        if (i % 3 == 0) msgs.push_back(trade(s, 50u, base, 7000 + i, 1003 + i));
        if (i % 7 == 0) msgs.push_back(sysev('S', 2000 + i));
        if (i % 11 == 0) {
            msgs.push_back(plu(Side::Sell, s, 0u, base + kPriceScale, 1004 + i));
        }
        if (i % 29 == 0) msgs.push_back(status(s, 'T', 1005 + i));
        if (i % 37 == 0) msgs.push_back(status(s, 'H', 1006 + i));
        out.push_back(segment(msgs, 1 + i * 8));
    }
    return out;
}

// How many handoffs a batched run makes: one per batch, with a short batch at
// the end of every pass.
std::uint64_t expected_batches(std::size_t segment_count,
                               std::size_t segments_per_batch, int repeat) {
    if (segments_per_batch < 1) segments_per_batch = 1;
    if (segment_count == 0 || repeat <= 0) return 0;
    const std::size_t per_pass =
        (segment_count + segments_per_batch - 1) / segments_per_batch;
    return static_cast<std::uint64_t>(per_pass) *
           static_cast<std::uint64_t>(repeat);
}

// A segment carrying one malformed message whose declared length runs past the
// end of the payload.
Bytes overrun_segment() {
    Bytes payload;
    put_u16(payload, 500);
    for (int i = 0; i < 6; ++i) put_u8(payload, 0x11u);
    Bytes out = header(static_cast<std::uint16_t>(payload.size()), 1);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

} // namespace

TEST(batched_matches_single_threaded_decode) {
    const std::vector<Bytes> segs = corpus(64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager batched;
    const PipelineStats stats =
        run_batched_replay(segs, 1, 16, 8, false, batched);

    CHECK_EQ(stats.messages, reference_messages);
    CHECK_EQ(batched.symbol_count(), reference.symbol_count());
    CHECK_EQ(batched.updates_applied(), reference.updates_applied());
    CHECK_EQ(batched.trades_seen(), reference.trades_seen());
    CHECK(same_books(reference, batched));
}

TEST(batched_equivalence_holds_at_every_batch_size) {
    // 64 segments, so 7 and 1000 both leave a partial final batch and 1000 is
    // larger than the whole capture.
    const std::vector<Bytes> segs = corpus(64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    const std::size_t batch_sizes[] = {1, 2, 7, 32, 1000};
    for (std::size_t batch : batch_sizes) {
        BookManager books;
        const PipelineStats stats =
            run_batched_replay(segs, 1, 16, batch, false, books);
        CHECK_EQ(stats.messages, reference_messages);
        CHECK_EQ(stats.segments_queued,
                 static_cast<std::uint64_t>(segs.size()));
        CHECK_EQ(stats.segments_decoded,
                 static_cast<std::uint64_t>(segs.size()));
        CHECK(same_books(reference, books));
    }
}

TEST(batched_equivalence_holds_at_every_batch_size_and_ring_capacity) {
    const std::vector<Bytes> segs = corpus(41);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    const std::size_t batch_sizes[] = {1, 2, 7, 32, 1000};
    const std::size_t capacities[] = {2, 4, 64, 1024};
    for (std::size_t batch : batch_sizes) {
        for (std::size_t cap : capacities) {
            BookManager books;
            const PipelineStats stats =
                run_batched_replay(segs, 1, cap, batch, false, books);
            CHECK_EQ(stats.messages, reference_messages);
            CHECK_EQ(stats.segments_decoded,
                     static_cast<std::uint64_t>(segs.size()));
            CHECK(same_books(reference, books));
        }
    }
}

TEST(batched_equivalence_holds_on_a_ring_of_two) {
    // The smallest ring, so the producer finds it full on nearly every batch.
    const std::vector<Bytes> segs = corpus(64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 2, 7, false, books);
    CHECK_EQ(stats.messages, reference_messages);
    CHECK(same_books(reference, books));
}

TEST(batched_equivalence_holds_on_the_wide_corpus) {
    const std::vector<Bytes> segs = wide_corpus(200, 64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 8, 16, false, books);
    CHECK_EQ(stats.messages, reference_messages);
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(64));
    CHECK(same_books(reference, books));
}

TEST(batched_batch_size_of_zero_clamps_to_one) {
    const std::vector<Bytes> segs = corpus(20);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 8, 0, true, books);
    CHECK_EQ(stats.messages, reference_messages);
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(segs.size()));
    // Clamped to one segment per batch, so there is one handoff per segment.
    CHECK_EQ(stats.handoff.count(), static_cast<std::uint64_t>(segs.size()));
    CHECK(same_books(reference, books));
}

TEST(batched_partial_final_batch_is_not_dropped) {
    // 37 is not a multiple of 8, so the last batch of every pass is short.
    const std::vector<Bytes> segs = corpus(37);
    for (int repeat = 1; repeat <= 3; ++repeat) {
        BookManager books;
        const PipelineStats stats =
            run_batched_replay(segs, repeat, 4, 8, false, books);
        const std::uint64_t expected =
            static_cast<std::uint64_t>(segs.size()) *
            static_cast<std::uint64_t>(repeat);
        CHECK_EQ(stats.segments_queued, expected);
        CHECK_EQ(stats.segments_decoded, expected);
    }
}

TEST(batched_partial_final_batch_is_not_dropped_at_odd_batch_sizes) {
    const std::vector<Bytes> segs = corpus(23);
    const std::size_t batch_sizes[] = {3, 5, 7, 11, 22, 24, 1000};
    for (std::size_t batch : batch_sizes) {
        BookManager books;
        const PipelineStats stats =
            run_batched_replay(segs, 2, 4, batch, false, books);
        const std::uint64_t expected =
            static_cast<std::uint64_t>(segs.size()) * 2;
        CHECK_EQ(stats.segments_queued, expected);
        CHECK_EQ(stats.segments_decoded, expected);
    }
}

TEST(batched_repeat_multiplies_messages) {
    const std::vector<Bytes> segs = corpus(16);

    BookManager one_books;
    const PipelineStats one =
        run_batched_replay(segs, 1, 16, 5, false, one_books);
    BookManager four_books;
    const PipelineStats four =
        run_batched_replay(segs, 4, 16, 5, false, four_books);

    CHECK(one.messages > 0);
    CHECK_EQ(four.messages, one.messages * 4);
    CHECK_EQ(four.segments_queued, one.segments_queued * 4);
    CHECK_EQ(four.segments_decoded, one.segments_decoded * 4);
}

TEST(batched_repeat_matches_single_threaded_decode) {
    const std::vector<Bytes> segs = corpus(24);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 3, reference);

    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 3, 2, 7, false, books);
    CHECK_EQ(stats.messages, reference_messages);
    CHECK(same_books(reference, books));
}

TEST(batched_repeat_of_zero_queues_nothing) {
    const std::vector<Bytes> segs = corpus(8);
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 0, 16, 4, true, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.handoff.count(), static_cast<std::uint64_t>(0));
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(0));
}

TEST(batched_negative_repeat_queues_nothing) {
    const std::vector<Bytes> segs = corpus(8);
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, -2, 16, 4, false, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(batched_empty_segment_list_returns_zeroed_stats) {
    const std::vector<Bytes> segs;
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 5, 16, 8, true, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.producer_stalls, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.handoff.count(), static_cast<std::uint64_t>(0));
    CHECK(stats.wall_nanos >= 0);
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(0));
}

TEST(batched_empty_segment_list_at_batch_size_zero_still_terminates) {
    const std::vector<Bytes> segs;
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 3, 2, 0, false, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(batched_single_segment_counts_its_messages) {
    std::vector<Bytes> segs;
    segs.push_back(segment({plu(Side::Buy, "ZVZZT", 100u, 99 * kPriceScale),
                            plu(Side::Sell, "ZVZZT", 200u, 101 * kPriceScale),
                            trade("ZVZZT", 50u, 100 * kPriceScale, 1)}));
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 4, 8, false, books);

    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(3));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(1));
    CHECK_EQ(books.updates_applied(), static_cast<std::uint64_t>(2));
    CHECK_EQ(books.trades_seen(), static_cast<std::uint64_t>(1));
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(1));
}

TEST(batched_applies_updates_in_wire_order) {
    // Three updates to the same bid level spread over three segments, so only
    // the last survives if the batching preserved order within and across
    // batches.
    std::vector<Bytes> segs;
    segs.push_back(segment({plu(Side::Buy, "AAPL", 100u, 50 * kPriceScale)}));
    segs.push_back(segment({plu(Side::Buy, "AAPL", 200u, 50 * kPriceScale)}, 5));
    segs.push_back(segment({plu(Side::Buy, "AAPL", 300u, 50 * kPriceScale)}, 9));

    const std::size_t batch_sizes[] = {1, 2, 3, 64};
    for (std::size_t batch : batch_sizes) {
        BookManager books;
        const PipelineStats stats =
            run_batched_replay(segs, 1, 2, batch, false, books);
        CHECK_EQ(stats.messages, static_cast<std::uint64_t>(3));

        const OrderBook* book = books.find(Symbol::from_text("AAPL"));
        CHECK(book != nullptr);
        Level best;
        CHECK(book->best_bid(best));
        CHECK_EQ(best.size, static_cast<std::uint32_t>(300));
        CHECK_EQ(book->bid_levels(), static_cast<std::size_t>(1));
    }
}

TEST(batched_heartbeat_segments_decode_with_no_messages) {
    std::vector<Bytes> segs(10, segment({}));
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 4, 4, false, books);
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(10));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(batched_short_segment_terminates_and_is_counted) {
    std::vector<Bytes> segs;
    segs.push_back(Bytes(39, 0u));
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 4, 8, false, books);
    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(1));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(1));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(batched_message_length_past_the_payload_terminates) {
    std::vector<Bytes> segs;
    segs.push_back(overrun_segment());
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 4, 8, false, books);
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(1));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(0));
}

TEST(batched_decodes_good_segments_around_malformed_ones) {
    const Bytes good =
        segment({plu(Side::Buy, "MSFT", 100u, 42 * kPriceScale),
                 plu(Side::Sell, "MSFT", 100u, 43 * kPriceScale)});
    const Bytes overrun = overrun_segment();

    std::vector<Bytes> segs;
    for (int i = 0; i < 20; ++i) {
        segs.push_back(good);
        segs.push_back(Bytes(39, 0u));
        segs.push_back(overrun);
    }

    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 2, 7, false, books);

    CHECK_EQ(stats.segments_queued, static_cast<std::uint64_t>(segs.size()));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(segs.size()));
    CHECK_EQ(stats.messages, static_cast<std::uint64_t>(40));
    CHECK_EQ(books.updates_applied(), static_cast<std::uint64_t>(40));
    CHECK_EQ(books.symbol_count(), static_cast<std::size_t>(1));
}

TEST(batched_malformed_mix_matches_single_threaded_decode) {
    std::vector<Bytes> segs = corpus(12);
    segs.push_back(Bytes(39, 0u));
    segs.push_back(segment({}));
    segs.push_back(overrun_segment());
    std::vector<Bytes> more = corpus(9);
    segs.insert(segs.end(), more.begin(), more.end());

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 2, reference);

    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 2, 2, 5, false, books);
    CHECK_EQ(stats.messages, reference_messages);
    CHECK(same_books(reference, books));
}

TEST(batched_without_handoff_measurement_leaves_the_histogram_empty) {
    const std::vector<Bytes> segs = corpus(32);
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 8, 8, false, books);
    CHECK_EQ(stats.handoff.count(), static_cast<std::uint64_t>(0));
    CHECK(stats.segments_decoded > 0);
}

TEST(batched_handoff_records_one_sample_per_batch_not_per_segment) {
    const std::vector<Bytes> segs = corpus(32);
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 8, 8, true, books);
    CHECK_EQ(stats.handoff.count(), static_cast<std::uint64_t>(4));
    CHECK_EQ(stats.segments_decoded, static_cast<std::uint64_t>(32));
    CHECK(stats.handoff.count() < stats.segments_decoded);
}

TEST(batched_handoff_sample_count_follows_the_batch_arithmetic) {
    const std::vector<Bytes> segs = corpus(37);
    const std::size_t batch_sizes[] = {1, 2, 7, 32, 1000};
    for (std::size_t batch : batch_sizes) {
        for (int repeat = 1; repeat <= 3; ++repeat) {
            BookManager books;
            const PipelineStats stats =
                run_batched_replay(segs, repeat, 8, batch, true, books);
            CHECK_EQ(stats.handoff.count(),
                     expected_batches(segs.size(), batch, repeat));
        }
    }
}

TEST(batched_handoff_percentiles_are_non_negative) {
    const std::vector<Bytes> segs = corpus(40);
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 2, 4, 6, true, books);
    CHECK(stats.handoff.count() > 0);
    CHECK(stats.handoff.min() >= 0);
    CHECK(stats.handoff.max() >= stats.handoff.min());
    CHECK(stats.handoff.percentile(0.5) >= 0);
    CHECK(stats.handoff.percentile(0.99) >= 0);
}

TEST(batched_handoff_measurement_does_not_change_the_books) {
    const std::vector<Bytes> segs = corpus(28);

    BookManager without;
    const PipelineStats a = run_batched_replay(segs, 1, 8, 6, false, without);
    BookManager with;
    const PipelineStats b = run_batched_replay(segs, 1, 8, 6, true, with);

    CHECK_EQ(a.messages, b.messages);
    CHECK(same_books(without, with));
}

TEST(batched_decodes_the_last_batch_pushed) {
    // Many more batches than ring slots, so the producer is still pushing while
    // the consumer drains. A consumer that reads producer_done after a failed
    // pop loses the tail of the run, and that race is narrow, so repeat the
    // whole replay rather than trusting one trial.
    const std::vector<Bytes> segs = corpus(120);
    const std::uint64_t expected = static_cast<std::uint64_t>(segs.size());
    for (int trial = 0; trial < 200; ++trial) {
        BookManager books;
        const PipelineStats stats =
            run_batched_replay(segs, 1, 2, 3, false, books);
        CHECK_EQ(stats.segments_queued, expected);
        CHECK_EQ(stats.segments_decoded, expected);
    }
}

TEST(batched_drains_the_ring_when_the_consumer_outruns_the_producer) {
    // Empty segments, so the consumer costs nothing per batch and spends the
    // run waiting. That is the schedule where a wrong order between the done
    // read and the final pop shows up.
    std::vector<Bytes> segs(400, segment({}));
    const std::uint64_t expected = static_cast<std::uint64_t>(segs.size());
    for (int trial = 0; trial < 2000; ++trial) {
        BookManager books;
        const PipelineStats stats =
            run_batched_replay(segs, 1, 2, 4, true, books);
        CHECK_EQ(stats.segments_queued, expected);
        CHECK_EQ(stats.segments_decoded, expected);
        CHECK_EQ(stats.handoff.count(), expected_batches(segs.size(), 4, 1));
    }
}

TEST(batched_message_total_survives_repeated_tiny_ring_runs) {
    const std::vector<Bytes> segs = corpus(60);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    for (int trial = 0; trial < 200; ++trial) {
        BookManager books;
        const PipelineStats stats =
            run_batched_replay(segs, 1, 2, 9, false, books);
        CHECK_EQ(stats.messages, reference_messages);
        CHECK(same_books(reference, books));
    }
}

TEST(batched_matches_the_naive_pipeline_exactly) {
    const std::vector<Bytes> segs = wide_corpus(120, 32);

    BookManager naive;
    const PipelineStats a = run_threaded_replay(segs, 2, 8, false, naive);
    BookManager batched;
    const PipelineStats b = run_batched_replay(segs, 2, 8, 16, false, batched);

    CHECK_EQ(a.messages, b.messages);
    CHECK_EQ(a.segments_queued, b.segments_queued);
    CHECK_EQ(a.segments_decoded, b.segments_decoded);
    CHECK(same_books(naive, batched));
}

TEST(batched_reports_a_non_negative_wall_time) {
    const std::vector<Bytes> segs = corpus(16);
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 1, 8, 4, false, books);
    CHECK(stats.wall_nanos >= 0);
}

TEST(batched_rate_is_positive_for_a_real_run) {
    const std::vector<Bytes> segs = corpus(64);
    BookManager books;
    const PipelineStats stats = run_batched_replay(segs, 4, 16, 8, false, books);
    CHECK(stats.messages > 0);
    if (stats.wall_nanos > 0) {
        CHECK(stats.messages_per_second() > 0.0);
    } else {
        CHECK_EQ(stats.messages_per_second(), 0.0);
    }
}

// shard_for.

TEST(shard_for_is_stable_across_calls) {
    const Symbol s = Symbol::from_text("AAPL");
    const std::size_t first = shard_for(s, 8);
    for (int i = 0; i < 100; ++i) CHECK_EQ(shard_for(s, 8), first);
}

TEST(shard_for_depends_only_on_the_symbol_bytes) {
    // Two symbols built different ways but with the same 8 wire bytes have to
    // route the same, or a symbol could land on two shards.
    const Symbol a = Symbol::from_text("IBM");
    const std::uint8_t wire[8] = {'I', 'B', 'M', ' ', ' ', ' ', ' ', ' '};
    const Symbol b = Symbol::from_wire(wire);
    CHECK(a == b);
    for (std::size_t n = 1; n <= 16; ++n) {
        CHECK_EQ(shard_for(a, n), shard_for(b, n));
    }
}

TEST(shard_for_stays_in_range_for_one_through_sixteen) {
    for (std::size_t n = 1; n <= 16; ++n) {
        for (int i = 0; i < 200; ++i) {
            const Symbol s = Symbol::from_text(symbol_name(i).c_str());
            CHECK(shard_for(s, n) < n);
        }
    }
}

TEST(shard_for_one_shard_always_returns_zero) {
    for (int i = 0; i < 200; ++i) {
        const Symbol s = Symbol::from_text(symbol_name(i).c_str());
        CHECK_EQ(shard_for(s, 1), static_cast<std::size_t>(0));
    }
}

TEST(shard_for_zero_shards_is_treated_as_one) {
    for (int i = 0; i < 100; ++i) {
        const Symbol s = Symbol::from_text(symbol_name(i).c_str());
        CHECK_EQ(shard_for(s, 0), static_cast<std::size_t>(0));
    }
}

TEST(shard_for_spreads_generated_symbols_over_several_shards) {
    // Not a quality claim about the hash, just that the routing is not constant,
    // because a constant would make every sharded test pass for the wrong
    // reason.
    for (std::size_t n : {2u, 4u, 8u, 16u}) {
        std::vector<int> hits(n, 0);
        for (int i = 0; i < 64; ++i) {
            hits[shard_for(Symbol::from_text(symbol_name(i).c_str()), n)] += 1;
        }
        int used = 0;
        for (std::size_t k = 0; k < n; ++k) {
            if (hits[k] > 0) ++used;
        }
        CHECK(used >= 2);
    }
}

TEST(shard_for_is_the_same_for_a_symbol_in_every_position) {
    // The same symbol routed from different corpus positions must agree, which
    // is what keeps one symbol's updates on one thread.
    const std::vector<std::size_t> counts = {1, 2, 3, 4, 8, 16};
    for (std::size_t n : counts) {
        const std::size_t want = shard_for(Symbol::from_text("SY0005"), n);
        for (int rep = 0; rep < 20; ++rep) {
            CHECK_EQ(shard_for(Symbol::from_text(symbol_name(5).c_str()), n),
                     want);
        }
    }
}

// Sharded replay.

TEST(sharded_matches_single_threaded_decode) {
    const std::vector<Bytes> segs = wide_corpus(256, 64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager merged;
    const ShardedStats stats =
        run_sharded_replay(segs, 1, 4, 64, false, merged);

    CHECK_EQ(stats.total.messages, reference_messages);
    CHECK_EQ(merged.symbol_count(), reference.symbol_count());
    CHECK_EQ(merged.updates_applied(), reference.updates_applied());
    CHECK_EQ(merged.trades_seen(), reference.trades_seen());
    CHECK(same_books(reference, merged));
}

TEST(sharded_equivalence_holds_at_every_shard_count) {
    const std::vector<Bytes> segs = wide_corpus(256, 64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    const std::size_t shard_counts[] = {1, 2, 3, 4, 8, 16};
    for (std::size_t shards : shard_counts) {
        BookManager merged;
        const ShardedStats stats =
            run_sharded_replay(segs, 1, shards, 64, false, merged);
        CHECK_EQ(stats.total.messages, reference_messages);
        // A symbol routed to two shards would make the merge refuse and leave
        // merged short, so this one assertion covers disjointness.
        CHECK_EQ(merged.symbol_count(), reference.symbol_count());
        CHECK_EQ(merged.updates_applied(), reference.updates_applied());
        CHECK_EQ(merged.trades_seen(), reference.trades_seen());
        CHECK(same_books(reference, merged));
    }
}

TEST(sharded_equivalence_holds_on_a_ring_of_two) {
    const std::vector<Bytes> segs = wide_corpus(200, 64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    const std::size_t shard_counts[] = {1, 2, 4, 8, 16};
    for (std::size_t shards : shard_counts) {
        BookManager merged;
        const ShardedStats stats =
            run_sharded_replay(segs, 1, shards, 2, false, merged);
        CHECK_EQ(stats.total.messages, reference_messages);
        CHECK_EQ(merged.symbol_count(), reference.symbol_count());
        CHECK(same_books(reference, merged));
    }
}

TEST(sharded_equivalence_holds_with_repeat) {
    const std::vector<Bytes> segs = wide_corpus(120, 32);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 3, reference);

    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 3, 8, 8, false, merged);
    CHECK_EQ(stats.total.messages, reference_messages);
    CHECK_EQ(merged.symbol_count(), reference.symbol_count());
    CHECK(same_books(reference, merged));
}

TEST(sharded_equivalence_holds_on_the_narrow_corpus) {
    // Four symbols and sixteen shards, so most shards see nothing at all.
    const std::vector<Bytes> segs = corpus(64);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 16, 8, false, merged);
    CHECK_EQ(stats.total.messages, reference_messages);
    CHECK_EQ(merged.symbol_count(), reference.symbol_count());
    CHECK(same_books(reference, merged));
}

TEST(sharded_several_shards_are_non_empty_on_a_wide_capture) {
    const std::vector<Bytes> segs = wide_corpus(256, 64);
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 8, 64, false, merged);

    int used = 0;
    for (std::uint64_t n : stats.per_shard_messages) {
        if (n > 0) ++used;
    }
    CHECK_EQ(stats.per_shard_messages.size(), static_cast<std::size_t>(8));
    CHECK(used >= 4);
}

TEST(sharded_per_shard_messages_sum_to_the_total) {
    const std::vector<Bytes> segs = wide_corpus(200, 64);
    const std::size_t shard_counts[] = {1, 2, 3, 4, 8, 16};
    for (std::size_t shards : shard_counts) {
        BookManager merged;
        const ShardedStats stats =
            run_sharded_replay(segs, 2, shards, 16, false, merged);
        std::uint64_t sum = 0;
        for (std::uint64_t n : stats.per_shard_messages) sum += n;
        CHECK_EQ(sum, stats.total.messages);
        CHECK_EQ(stats.per_shard_messages.size(), shards);
        CHECK_EQ(stats.shard_count, shards);
    }
}

TEST(sharded_messages_with_no_symbol_land_on_shard_zero) {
    // System events only, so every message has to route to shard 0.
    std::vector<Bytes> segs;
    for (int i = 0; i < 40; ++i) {
        segs.push_back(segment({sysev('S', 1000 + i), sysev('M', 2000 + i)},
                               1 + i * 2));
    }
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 4, 8, false, merged);

    CHECK_EQ(stats.total.messages, static_cast<std::uint64_t>(80));
    CHECK_EQ(stats.per_shard_messages[0], static_cast<std::uint64_t>(80));
    CHECK_EQ(stats.per_shard_messages[1], static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.per_shard_messages[2], static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.per_shard_messages[3], static_cast<std::uint64_t>(0));
    CHECK_EQ(merged.symbol_count(), static_cast<std::size_t>(0));
}

TEST(sharded_unknown_type_with_no_room_for_a_symbol_lands_on_shard_zero) {
    // A 4-byte body of an unrecognised type: too short to hold a symbol, so it
    // goes to shard 0 and decodes as Unknown rather than being dropped.
    Bytes runt;
    put_u8(runt, static_cast<std::uint8_t>('Q'));
    put_u8(runt, 0u);
    put_u8(runt, 0u);
    put_u8(runt, 0u);

    std::vector<Bytes> segs;
    for (int i = 0; i < 20; ++i) segs.push_back(segment({runt}, 1 + i));

    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 8, 8, false, merged);
    CHECK_EQ(stats.total.messages, static_cast<std::uint64_t>(20));
    CHECK_EQ(stats.per_shard_messages[0], static_cast<std::uint64_t>(20));
    for (std::size_t s = 1; s < 8; ++s) {
        CHECK_EQ(stats.per_shard_messages[s], static_cast<std::uint64_t>(0));
    }
}

TEST(sharded_one_symbol_capture_puts_every_book_message_on_one_shard) {
    std::vector<Bytes> segs;
    for (int i = 0; i < 64; ++i) {
        segs.push_back(segment(
            {plu(Side::Buy, "ZVZZT", 100u + static_cast<std::uint32_t>(i),
                 99 * kPriceScale, 1000 + i)},
            1 + i));
    }
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 8, 8, false, merged);

    int used = 0;
    for (std::uint64_t n : stats.per_shard_messages) {
        if (n > 0) ++used;
    }
    CHECK_EQ(used, 1);
    CHECK_EQ(stats.total.messages, static_cast<std::uint64_t>(64));
    CHECK_EQ(merged.symbol_count(), static_cast<std::size_t>(1));
}

TEST(sharded_shard_count_of_zero_clamps_to_one) {
    const std::vector<Bytes> segs = wide_corpus(80, 16);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 0, 8, false, merged);
    CHECK_EQ(stats.shard_count, static_cast<std::size_t>(1));
    CHECK_EQ(stats.per_shard_messages.size(), static_cast<std::size_t>(1));
    CHECK_EQ(stats.total.messages, reference_messages);
    CHECK(same_books(reference, merged));
}

TEST(sharded_repeat_multiplies_messages) {
    const std::vector<Bytes> segs = wide_corpus(40, 16);

    BookManager one_books;
    const ShardedStats one = run_sharded_replay(segs, 1, 4, 16, false, one_books);
    BookManager three_books;
    const ShardedStats three =
        run_sharded_replay(segs, 3, 4, 16, false, three_books);

    CHECK(one.total.messages > 0);
    CHECK_EQ(three.total.messages, one.total.messages * 3);
    CHECK_EQ(three.total.segments_decoded, one.total.segments_decoded * 3);
    for (std::size_t s = 0; s < 4; ++s) {
        CHECK_EQ(three.per_shard_messages[s], one.per_shard_messages[s] * 3);
    }
}

TEST(sharded_repeat_of_zero_decodes_nothing) {
    const std::vector<Bytes> segs = wide_corpus(16, 8);
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 0, 4, 8, true, merged);
    CHECK_EQ(stats.total.messages, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.total.segments_queued, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.total.segments_decoded, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.total.handoff.count(), static_cast<std::uint64_t>(0));
    CHECK_EQ(merged.symbol_count(), static_cast<std::size_t>(0));
}

TEST(sharded_empty_segment_list_does_not_hang) {
    const std::vector<Bytes> segs;
    const std::size_t shard_counts[] = {1, 2, 4, 8, 16};
    for (std::size_t shards : shard_counts) {
        BookManager merged;
        const ShardedStats stats =
            run_sharded_replay(segs, 5, shards, 2, true, merged);
        CHECK_EQ(stats.total.messages, static_cast<std::uint64_t>(0));
        CHECK_EQ(stats.total.segments_queued, static_cast<std::uint64_t>(0));
        CHECK_EQ(stats.total.segments_decoded, static_cast<std::uint64_t>(0));
        CHECK_EQ(stats.total.producer_stalls, static_cast<std::uint64_t>(0));
        CHECK_EQ(stats.total.handoff.count(), static_cast<std::uint64_t>(0));
        CHECK(stats.total.wall_nanos >= 0);
        CHECK_EQ(merged.symbol_count(), static_cast<std::size_t>(0));
    }
}

TEST(sharded_counts_every_segment_it_framed) {
    const std::vector<Bytes> segs = wide_corpus(53, 16);
    for (int repeat = 1; repeat <= 3; ++repeat) {
        BookManager merged;
        const ShardedStats stats =
            run_sharded_replay(segs, repeat, 8, 4, false, merged);
        const std::uint64_t expected =
            static_cast<std::uint64_t>(segs.size()) *
            static_cast<std::uint64_t>(repeat);
        CHECK_EQ(stats.total.segments_queued, expected);
        CHECK_EQ(stats.total.segments_decoded, expected);
    }
}

TEST(sharded_partial_batches_are_flushed) {
    // Far fewer messages than kMessagesPerBatch per shard, so every shard's
    // only batch is a partial one that exists solely because of the flush.
    std::vector<Bytes> segs;
    segs.push_back(segment({plu(Side::Buy, "SY0000", 100u, 10 * kPriceScale),
                            plu(Side::Buy, "SY0001", 100u, 11 * kPriceScale),
                            plu(Side::Buy, "SY0002", 100u, 12 * kPriceScale),
                            plu(Side::Buy, "SY0003", 100u, 13 * kPriceScale)}));

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    for (std::size_t shards = 1; shards <= 16; ++shards) {
        BookManager merged;
        const ShardedStats stats =
            run_sharded_replay(segs, 1, shards, 2, false, merged);
        CHECK_EQ(stats.total.messages, reference_messages);
        CHECK_EQ(merged.symbol_count(), static_cast<std::size_t>(4));
        CHECK(same_books(reference, merged));
    }
}

TEST(sharded_malformed_segments_terminate_and_good_ones_still_decode) {
    const Bytes good =
        segment({plu(Side::Buy, "MSFT", 100u, 42 * kPriceScale),
                 plu(Side::Sell, "MSFT", 100u, 43 * kPriceScale)});
    const Bytes overrun = overrun_segment();

    std::vector<Bytes> segs;
    for (int i = 0; i < 20; ++i) {
        segs.push_back(good);
        segs.push_back(Bytes(39, 0u));
        segs.push_back(overrun);
    }

    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 4, 4, false, merged);
    CHECK_EQ(stats.total.segments_queued,
             static_cast<std::uint64_t>(segs.size()));
    CHECK_EQ(stats.total.segments_decoded,
             static_cast<std::uint64_t>(segs.size()));
    CHECK_EQ(stats.total.messages, static_cast<std::uint64_t>(40));
    CHECK_EQ(merged.updates_applied(), static_cast<std::uint64_t>(40));
    CHECK_EQ(merged.symbol_count(), static_cast<std::size_t>(1));
}

TEST(sharded_malformed_mix_matches_single_threaded_decode) {
    std::vector<Bytes> segs = wide_corpus(40, 16);
    segs.push_back(Bytes(39, 0u));
    segs.push_back(segment({}));
    segs.push_back(overrun_segment());
    std::vector<Bytes> more = wide_corpus(31, 9);
    segs.insert(segs.end(), more.begin(), more.end());

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 2, reference);

    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 2, 8, 4, false, merged);
    CHECK_EQ(stats.total.messages, reference_messages);
    CHECK_EQ(merged.symbol_count(), reference.symbol_count());
    CHECK(same_books(reference, merged));
}

TEST(sharded_truncated_message_body_is_not_counted) {
    // A 'T' body with only 20 of its 38 bytes. Long enough to hold the symbol,
    // so it routes by symbol, and short enough that the decode rejects it.
    Bytes short_trade;
    put_u8(short_trade, static_cast<std::uint8_t>('T'));
    put_u8(short_trade, 0u);
    put_i64(short_trade, 1000);
    put_symbol(short_trade, "AAPL");
    put_u16(short_trade, 7);

    std::vector<Bytes> segs;
    segs.push_back(segment({short_trade,
                            plu(Side::Buy, "AAPL", 100u, 50 * kPriceScale)}));

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 4, 8, false, merged);
    CHECK_EQ(stats.total.messages, reference_messages);
    CHECK_EQ(stats.total.messages, static_cast<std::uint64_t>(1));
    CHECK(same_books(reference, merged));
}

TEST(sharded_without_handoff_measurement_leaves_the_histogram_empty) {
    const std::vector<Bytes> segs = wide_corpus(100, 32);
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 4, 16, false, merged);
    CHECK_EQ(stats.total.handoff.count(), static_cast<std::uint64_t>(0));
    CHECK(stats.total.segments_decoded > 0);
}

TEST(sharded_handoff_histogram_is_merged_from_the_shards) {
    const std::vector<Bytes> segs = wide_corpus(200, 64);
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 4, 16, true, merged);
    CHECK(stats.total.handoff.count() > 0);
    // One sample per batch, so there are far fewer samples than messages.
    CHECK(stats.total.handoff.count() < stats.total.messages);
    CHECK(stats.total.handoff.min() >= 0);
    CHECK(stats.total.handoff.max() >= stats.total.handoff.min());
    CHECK(stats.total.handoff.percentile(0.5) >= 0);
}

TEST(sharded_handoff_measurement_does_not_change_the_books) {
    const std::vector<Bytes> segs = wide_corpus(120, 32);

    BookManager without;
    const ShardedStats a = run_sharded_replay(segs, 1, 8, 16, false, without);
    BookManager with;
    const ShardedStats b = run_sharded_replay(segs, 1, 8, 16, true, with);

    CHECK_EQ(a.total.messages, b.total.messages);
    CHECK(same_books(without, with));
}

TEST(sharded_reports_a_non_negative_wall_time) {
    const std::vector<Bytes> segs = wide_corpus(40, 16);
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 4, 16, false, merged);
    CHECK(stats.total.wall_nanos >= 0);
}

TEST(sharded_rate_is_positive_for_a_real_run) {
    const std::vector<Bytes> segs = wide_corpus(200, 64);
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 2, 4, 64, false, merged);
    CHECK(stats.total.messages > 0);
    if (stats.total.wall_nanos > 0) {
        CHECK(stats.total.messages_per_second() > 0.0);
    } else {
        CHECK_EQ(stats.total.messages_per_second(), 0.0);
    }
}

TEST(sharded_repeated_runs_give_the_same_answer) {
    // The merged result must not depend on how the shards interleaved, so run
    // the same capture many times and compare every one to the reference.
    const std::vector<Bytes> segs = wide_corpus(120, 32);

    BookManager reference;
    const std::uint64_t reference_messages =
        decode_single_threaded(segs, 1, reference);

    for (int trial = 0; trial < 60; ++trial) {
        BookManager merged;
        const ShardedStats stats =
            run_sharded_replay(segs, 1, 8, 2, false, merged);
        CHECK_EQ(stats.total.messages, reference_messages);
        CHECK_EQ(merged.symbol_count(), reference.symbol_count());
        CHECK(same_books(reference, merged));
    }
}

TEST(sharded_merge_fills_an_empty_manager_with_every_counter) {
    const std::vector<Bytes> segs = wide_corpus(64, 16);

    BookManager reference;
    decode_single_threaded(segs, 1, reference);

    BookManager merged;
    CHECK_EQ(merged.symbol_count(), static_cast<std::size_t>(0));
    const ShardedStats stats = run_sharded_replay(segs, 1, 4, 16, false, merged);
    CHECK_EQ(merged.symbol_count(), reference.symbol_count());
    CHECK_EQ(merged.updates_applied(), reference.updates_applied());
    CHECK_EQ(merged.trades_seen(), reference.trades_seen());
    CHECK_EQ(merged.crossed_books_observed(),
             reference.crossed_books_observed());
    CHECK(stats.total.messages > 0);
}

// Shard imbalance.

TEST(imbalance_is_one_for_a_single_shard) {
    const std::vector<Bytes> segs = wide_corpus(100, 64);
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 1, 16, false, merged);
    CHECK_EQ(stats.worst_shard_imbalance(), 1.0);
}

TEST(imbalance_is_one_when_no_messages_were_routed) {
    const std::vector<Bytes> segs;
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 8, 16, false, merged);
    CHECK_EQ(stats.total.messages, static_cast<std::uint64_t>(0));
    CHECK_EQ(stats.worst_shard_imbalance(), 1.0);
}

TEST(imbalance_is_one_for_a_default_constructed_stats) {
    const ShardedStats stats;
    CHECK_EQ(stats.worst_shard_imbalance(), 1.0);
}

TEST(imbalance_is_one_for_a_perfectly_even_split) {
    ShardedStats stats;
    stats.shard_count = 4;
    stats.per_shard_messages = {100, 100, 100, 100};
    CHECK_EQ(stats.worst_shard_imbalance(), 1.0);
}

TEST(imbalance_equals_the_shard_count_when_one_shard_has_everything) {
    ShardedStats stats;
    stats.shard_count = 8;
    stats.per_shard_messages = {800, 0, 0, 0, 0, 0, 0, 0};
    CHECK_EQ(stats.worst_shard_imbalance(), 8.0);
}

TEST(imbalance_is_two_when_one_shard_has_half_of_a_four_way_split) {
    ShardedStats stats;
    stats.shard_count = 4;
    stats.per_shard_messages = {200, 100, 50, 50};
    // Mean is 100, worst is 200.
    CHECK_EQ(stats.worst_shard_imbalance(), 2.0);
}

TEST(imbalance_for_a_single_symbol_capture_is_the_shard_count) {
    // Every book message lands on one shard, so the split is as bad as it gets.
    std::vector<Bytes> segs;
    for (int i = 0; i < 64; ++i) {
        segs.push_back(segment(
            {plu(Side::Buy, "ZVZZT", 100u + static_cast<std::uint32_t>(i),
                 99 * kPriceScale, 1000 + i)},
            1 + i));
    }
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 8, 16, false, merged);
    CHECK_EQ(stats.worst_shard_imbalance(), 8.0);
}

TEST(imbalance_for_a_wide_capture_stays_modest) {
    // 64 symbols over 8 shards. The exact value depends on the hash, so the
    // assertion is the range a usable split has to be in rather than a number
    // pinned to today's hash.
    const std::vector<Bytes> segs = wide_corpus(256, 64);
    BookManager merged;
    const ShardedStats stats = run_sharded_replay(segs, 1, 8, 64, false, merged);
    CHECK(stats.worst_shard_imbalance() >= 1.0);
    CHECK(stats.worst_shard_imbalance() < 3.0);
}

TEST(imbalance_is_never_below_one) {
    const std::vector<Bytes> segs = wide_corpus(200, 64);
    const std::size_t shard_counts[] = {1, 2, 3, 4, 8, 16};
    for (std::size_t shards : shard_counts) {
        BookManager merged;
        const ShardedStats stats =
            run_sharded_replay(segs, 1, shards, 16, false, merged);
        CHECK(stats.worst_shard_imbalance() >= 1.0);
        CHECK(stats.worst_shard_imbalance() <=
              static_cast<double>(shards) + 1e-9);
    }
}
