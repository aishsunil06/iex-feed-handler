#include "iexfh/pipeline.hpp"

#include "iexfh/deep.hpp"
#include "iexfh/iextp.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <thread>
#include <utility>

namespace iexfh {
namespace {

std::int64_t steady_nanos() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

// The slot array has to be a power of two for the wrap to be a mask, and the
// header fixes capacity() at slots_.size() - 1, so the usable capacity is one
// below the rounded-up request. A request of 0 or 1 still has to produce a ring
// that can hold something, hence the floor of two slots.
std::size_t round_up_pow2(std::size_t n) {
    if (n < 2) return 2;
    std::size_t p = 2;
    while (p < n) {
        // Stop before the shift overflows rather than wrapping to zero and
        // allocating a ring with no slots at all.
        if (p > (static_cast<std::size_t>(-1) >> 1)) return p;
        p <<= 1;
    }
    return p;
}

} // namespace

template <typename T>
SpscRing<T>::SpscRing(std::size_t capacity_pow2)
    : slots_(round_up_pow2(capacity_pow2)),
      mask_(slots_.size() - 1) {}

template <typename T>
bool SpscRing<T>::try_push(const T& value) {
    // head_ is written only by the producer, so the producer can read its own
    // value with a relaxed load. tail_ comes from the consumer and needs an
    // acquire so the slot the consumer just freed is visible as free.
    const std::size_t head = head_.load(std::memory_order_relaxed);
    const std::size_t next = (head + 1) & mask_;
    if (next == tail_.load(std::memory_order_acquire)) return false;

    slots_[head] = value;
    // Release so the consumer that sees this head also sees the slot contents.
    head_.store(next, std::memory_order_release);
    return true;
}

template <typename T>
bool SpscRing<T>::try_pop(T& out) {
    const std::size_t tail = tail_.load(std::memory_order_relaxed);
    if (tail == head_.load(std::memory_order_acquire)) return false;

    out = slots_[tail];
    // Release so the producer that sees this tail does not overwrite the slot
    // before the read above has completed.
    tail_.store((tail + 1) & mask_, std::memory_order_release);
    return true;
}

template <typename T>
bool SpscRing<T>::empty() const {
    // Called from either thread, so neither index can be read relaxed here.
    const std::size_t head = head_.load(std::memory_order_acquire);
    const std::size_t tail = tail_.load(std::memory_order_acquire);
    return head == tail;
}

// SpscRing is declared in the header but defined here, so every type the
// pipeline and its tests queue needs an explicit instantiation. This is
// deliberate: it keeps the ring's memory ordering in one translation unit
// instead of inlined into every caller. A missing instantiation shows up as a
// link error, which is the signal to add the type below.
template class SpscRing<SegmentRef>;
template class SpscRing<SegmentRange>;
template class SpscRing<MessageBatch>;
template class SpscRing<int>;

double PipelineStats::messages_per_second() const {
    if (wall_nanos <= 0) return 0.0;
    return static_cast<double>(messages) /
           (static_cast<double>(wall_nanos) / 1e9);
}

PipelineStats run_threaded_replay(
    const std::vector<std::vector<std::uint8_t>>& segments,
    int repeat,
    std::size_t ring_capacity_pow2,
    bool measure_handoff,
    BookManager& books) {
    PipelineStats stats;

    SpscRing<SegmentRef> ring(ring_capacity_pow2);
    std::atomic<bool> producer_done{false};

    // Each thread accumulates into its own locals and the totals are merged
    // after the joins, so the two threads never write the same memory.
    std::uint64_t queued = 0;
    std::uint64_t producer_stalls = 0;
    std::uint64_t decoded = 0;
    std::uint64_t messages = 0;
    std::uint64_t consumer_stalls = 0;
    LatencyHistogram handoff;

    const std::int64_t start = steady_nanos();

    std::thread producer([&] {
        for (int pass = 0; pass < repeat; ++pass) {
            for (const std::vector<std::uint8_t>& segment : segments) {
                SegmentRef ref;
                ref.data = segment.data();
                ref.size = static_cast<std::uint32_t>(segment.size());
                // Only timestamp when asked. Reading the clock costs more than
                // the handoff it would be measuring.
                ref.enqueued_ns = measure_handoff ? steady_nanos() : 0;

                while (!ring.try_push(ref)) {
                    ++producer_stalls;
                    // Yield rather than spin hot, so this still makes progress
                    // when both threads share one core.
                    std::this_thread::yield();
                }
                ++queued;
            }
        }
        // Release, so a consumer that observes this flag also observes every
        // push above.
        producer_done.store(true, std::memory_order_release);
    });

    std::thread consumer([&] {
        for (;;) {
            // Read the flag BEFORE attempting the pop. A pop that fails after
            // done was already observed proves the ring is drained, because
            // every push happened before the flag was set. Reading the flag
            // after a failed pop would drop anything pushed in between.
            const bool done = producer_done.load(std::memory_order_acquire);

            SegmentRef ref;
            if (!ring.try_pop(ref)) {
                if (done) break;
                ++consumer_stalls;
                std::this_thread::yield();
                continue;
            }

            // books is touched only on this thread. BookManager is not thread
            // safe and does not need to be, because the producer never looks
            // at it.
            for_each_message(ByteView{ref.data, ref.size}, [&](ByteView body) {
                const DeepDecodeResult decoded_msg = decode_deep_message(body);
                if (!decoded_msg.ok()) return;
                books.on_message(decoded_msg.message);
                ++messages;
            });
            ++decoded;

            if (measure_handoff) {
                handoff.record(steady_nanos() - ref.enqueued_ns);
            }
        }
    });

    producer.join();
    consumer.join();

    stats.wall_nanos = steady_nanos() - start;
    stats.segments_queued = queued;
    stats.segments_decoded = decoded;
    stats.messages = messages;
    stats.producer_stalls = producer_stalls;
    stats.consumer_stalls = consumer_stalls;
    stats.handoff = handoff;
    return stats;
}

namespace {

// Retry budget for a failed try_push or try_pop before the thread gives up its
// core. yield() is a syscall, and the naive one-segment-per-handoff pipeline
// paid one every time it found the ring full, which was tens of thousands of
// times in a run of a few hundred milliseconds. When the other thread is
// already running on another core a slot frees up in well under a microsecond,
// so retrying a few hundred times first turns nearly all of those syscalls into
// nothing.
//
// run_threaded_replay deliberately keeps its bare yield(). It is the baseline
// the batched version is measured against, and changing both the handoff size
// and the wait strategy at once would leave no way to tell which of the two
// bought the speedup.
constexpr int kSpinsBeforeYield = 400;

void backoff(int& spins) {
    if (spins < kSpinsBeforeYield) {
        ++spins;
        return;
    }
    spins = 0;
    std::this_thread::yield();
}

} // namespace

PipelineStats run_batched_replay(
    const std::vector<std::vector<std::uint8_t>>& segments,
    int repeat,
    std::size_t ring_capacity_pow2,
    std::size_t segments_per_batch,
    bool measure_handoff,
    BookManager& books) {
    PipelineStats stats;

    // A batch of zero segments would push empty ranges forever without making
    // progress, so the floor is one, which degenerates to the naive handoff.
    if (segments_per_batch < 1) segments_per_batch = 1;

    SpscRing<SegmentRange> ring(ring_capacity_pow2);
    std::atomic<bool> producer_done{false};

    std::uint64_t queued = 0;
    std::uint64_t producer_stalls = 0;
    std::uint64_t decoded = 0;
    std::uint64_t messages = 0;
    std::uint64_t consumer_stalls = 0;
    LatencyHistogram handoff;

    const std::int64_t start = steady_nanos();

    std::thread producer([&] {
        int spins = 0;
        for (int pass = 0; pass < repeat; ++pass) {
            std::size_t i = 0;
            while (i < segments.size()) {
                // The tail of each pass is short whenever the segment count is
                // not a multiple of the batch size. Clamping the count here is
                // what flushes that partial batch instead of dropping it.
                std::size_t n = segments.size() - i;
                if (n > segments_per_batch) n = segments_per_batch;

                SegmentRange range;
                range.first = static_cast<std::uint32_t>(i);
                range.count = static_cast<std::uint32_t>(n);
                range.enqueued_ns = measure_handoff ? steady_nanos() : 0;

                while (!ring.try_push(range)) {
                    ++producer_stalls;
                    backoff(spins);
                }
                // Counted in segments rather than batches, so these totals mean
                // the same thing they do in run_threaded_replay and the two
                // runs can be compared without rescaling.
                queued += n;
                i += n;
            }
        }
        // Release, so a consumer that observes this flag also observes every
        // push above.
        producer_done.store(true, std::memory_order_release);
    });

    std::thread consumer([&] {
        int spins = 0;
        for (;;) {
            // Same termination invariant as the naive version: read the flag
            // BEFORE attempting the pop. A pop that fails after done was
            // already observed proves the ring is drained, because every push
            // happened before the flag was set. Reading the flag after a failed
            // pop would drop whatever was pushed in between, which is always
            // the tail of the run.
            const bool done = producer_done.load(std::memory_order_acquire);

            SegmentRange range;
            if (!ring.try_pop(range)) {
                if (done) break;
                ++consumer_stalls;
                backoff(spins);
                continue;
            }

            // books is touched only on this thread, exactly as in the naive
            // version, so BookManager still needs no locking.
            for (std::uint32_t k = 0; k < range.count; ++k) {
                const std::vector<std::uint8_t>& seg = segments[range.first + k];
                for_each_message(ByteView{seg.data(), seg.size()},
                                 [&](ByteView body) {
                                     const DeepDecodeResult decoded_msg =
                                         decode_deep_message(body);
                                     if (!decoded_msg.ok()) return;
                                     books.on_message(decoded_msg.message);
                                     ++messages;
                                 });
            }
            decoded += range.count;

            if (measure_handoff) {
                // One sample per batch, because a batch is one handoff.
                // Recording per segment would report the same queue latency
                // range.count times and make the histogram indistinguishable
                // from the naive version's, which is the thing being compared.
                handoff.record(steady_nanos() - range.enqueued_ns);
            }
        }
    });

    producer.join();
    consumer.join();

    stats.wall_nanos = steady_nanos() - start;
    stats.segments_queued = queued;
    stats.segments_decoded = decoded;
    stats.messages = messages;
    stats.producer_stalls = producer_stalls;
    stats.consumer_stalls = consumer_stalls;
    stats.handoff = handoff;
    return stats;
}

// Sharding the book by symbol.
//
// Why this is correct, and it is the whole argument: every message for a given
// symbol hashes to the same shard, so one shard sees that symbol's updates in
// wire order and per-symbol ordering survives. And a price level book for one
// symbol is completely independent of every other symbol's, so how the shards
// interleave with each other cannot change any book. Together those two facts
// mean the merged result is what a single thread would have produced, while
// each shard's BookManager is owned by exactly one thread and needs no locking.
//
// What the argument does not cover: anything that reads across symbols, such as
// a cross-symbol index or a global sequence check. Adding one of those would
// break this and would have to be built on top of the merge instead.

std::size_t shard_for(const Symbol& symbol, std::size_t shard_count) {
    if (shard_count == 0) shard_count = 1;
    // Depends on nothing but the symbol's 8 wire bytes, so routing is stable
    // across runs, across threads, and across repeats of the same capture.
    return SymbolHash{}(symbol) % shard_count;
}

namespace {

// Per docs/PROTOCOL.md every DEEP message that carries a symbol puts it at the
// same offset, which is what lets the reader route without decoding.
constexpr std::size_t kSymbolOffset = 10;
constexpr std::size_t kSymbolBytes = 8;

bool deep_type_has_symbol(std::uint8_t type_byte) {
    switch (type_byte) {
        case 'D': case 'H': case 'O': case 'P': case 'E':
        case '8': case '5': case 'T': case 'X': case 'B': case 'A':
            return true;
        default:
            // 'S', the system event, has no symbol. An unrecognised type has no
            // layout we can trust to hold one either, so both go to shard 0.
            return false;
    }
}

// Routing decision for one message body: the type byte and, when the type has
// one, the 8 symbol bytes. Nothing else is read, so a message costs a switch
// and a hash on the reader thread instead of a full decode.
std::size_t shard_for_body(ByteView body, std::size_t shard_count) {
    if (body.size == 0) return 0;
    if (!deep_type_has_symbol(body.data[0])) return 0;
    // Too short to hold the symbol, so there is nothing to hash. The decode on
    // shard 0 will reject it.
    if (body.size < kSymbolOffset + kSymbolBytes) return 0;
    return shard_for(Symbol::from_wire(body.data + kSymbolOffset), shard_count);
}

// One cache line each, so two shard threads bumping their own message counter
// do not keep invalidating the same line.
struct alignas(64) ShardCounters {
    std::uint64_t messages = 0;
    std::uint64_t stalls = 0;
    LatencyHistogram handoff;
};

} // namespace

double ShardedStats::worst_shard_imbalance() const {
    if (per_shard_messages.size() <= 1) return 1.0;

    std::uint64_t total_messages = 0;
    std::uint64_t worst = 0;
    for (std::uint64_t n : per_shard_messages) {
        total_messages += n;
        if (n > worst) worst = n;
    }
    // No messages means no imbalance to report, and the mean would be zero.
    if (total_messages == 0) return 1.0;

    const double mean = static_cast<double>(total_messages) /
                        static_cast<double>(per_shard_messages.size());
    return static_cast<double>(worst) / mean;
}

ShardedStats run_sharded_replay(
    const std::vector<std::vector<std::uint8_t>>& segments,
    int repeat,
    std::size_t shard_count,
    std::size_t ring_capacity_pow2,
    bool measure_handoff,
    BookManager& merged) {
    if (shard_count < 1) shard_count = 1;

    ShardedStats stats;
    stats.shard_count = shard_count;
    stats.per_shard_messages.assign(shard_count, 0);

    // SpscRing owns atomics, so it is neither copyable nor movable and cannot
    // live directly in a vector.
    std::vector<std::unique_ptr<SpscRing<MessageBatch>>> rings;
    rings.reserve(shard_count);
    for (std::size_t s = 0; s < shard_count; ++s) {
        rings.emplace_back(new SpscRing<MessageBatch>(ring_capacity_pow2));
    }

    std::vector<BookManager> shard_books(shard_count);
    std::vector<ShardCounters> counters(shard_count);

    std::atomic<bool> reader_done{false};
    std::uint64_t segments_framed = 0;
    std::uint64_t reader_stalls = 0;

    const std::int64_t start = steady_nanos();

    std::thread reader([&] {
        int spins = 0;
        // Partial batches live here between segments, so a shard that only sees
        // a message every few segments still gets its messages in order.
        std::vector<MessageBatch> pending(shard_count);

        for (int pass = 0; pass < repeat; ++pass) {
            for (const std::vector<std::uint8_t>& segment : segments) {
                for_each_message(ByteView{segment.data(), segment.size()},
                                 [&](ByteView body) {
                    const std::size_t s = shard_for_body(body, shard_count);
                    MessageBatch& batch = pending[s];
                    batch.items[batch.count].data = body.data;
                    batch.items[batch.count].size =
                        static_cast<std::uint32_t>(body.size);
                    ++batch.count;
                    if (batch.count == kMessagesPerBatch) {
                        batch.enqueued_ns = measure_handoff ? steady_nanos() : 0;
                        while (!rings[s]->try_push(batch)) {
                            ++reader_stalls;
                            backoff(spins);
                        }
                        batch.count = 0;
                    }
                });
                ++segments_framed;
            }
        }

        // Every partial batch has to be pushed before the flag is set, because
        // a shard that observes done and then finds its ring empty stops for
        // good.
        for (std::size_t s = 0; s < shard_count; ++s) {
            if (pending[s].count == 0) continue;
            pending[s].enqueued_ns = measure_handoff ? steady_nanos() : 0;
            while (!rings[s]->try_push(pending[s])) {
                ++reader_stalls;
                backoff(spins);
            }
            pending[s].count = 0;
        }
        // Release, so a shard that observes this flag also observes every push
        // above, including the flushes.
        reader_done.store(true, std::memory_order_release);
    });

    std::vector<std::thread> shard_threads;
    shard_threads.reserve(shard_count);
    for (std::size_t s = 0; s < shard_count; ++s) {
        shard_threads.emplace_back([&, s] {
            int spins = 0;
            ShardCounters& counter = counters[s];
            // This shard's own BookManager. No other thread reads or writes it
            // until after the join, so it needs no synchronisation at all.
            BookManager& books = shard_books[s];

            for (;;) {
                // Same ordering as the other two pipelines: flag first, then
                // the pop. A failed pop after a seen flag proves this ring is
                // drained.
                const bool done = reader_done.load(std::memory_order_acquire);

                MessageBatch batch;
                if (!rings[s]->try_pop(batch)) {
                    if (done) break;
                    ++counter.stalls;
                    backoff(spins);
                    continue;
                }

                for (std::uint32_t k = 0; k < batch.count; ++k) {
                    const DeepDecodeResult decoded_msg = decode_deep_message(
                        ByteView{batch.items[k].data, batch.items[k].size});
                    if (!decoded_msg.ok()) continue;
                    books.on_message(decoded_msg.message);
                    ++counter.messages;
                }

                if (measure_handoff) {
                    // One sample per batch, for the same reason as the batched
                    // pipeline: a batch is one handoff.
                    counter.handoff.record(steady_nanos() - batch.enqueued_ns);
                }
            }
        });
    }

    reader.join();
    for (std::thread& t : shard_threads) t.join();

    const std::int64_t end = steady_nanos();

    std::uint64_t total_messages = 0;
    std::uint64_t shard_stalls = 0;
    for (std::size_t s = 0; s < shard_count; ++s) {
        stats.per_shard_messages[s] = counters[s].messages;
        total_messages += counters[s].messages;
        shard_stalls += counters[s].stalls;
        stats.total.handoff.merge(counters[s].handoff);
    }

    // Merged in shard order so the result does not depend on thread scheduling.
    for (std::size_t s = 0; s < shard_count; ++s) {
        if (!merged.absorb(shard_books[s])) {
            // A symbol held by two shards means the routing is broken. Picking
            // a winner here would produce a book that looks plausible and is
            // wrong, so this shard's symbols are left out and `merged` comes
            // back short, which any symbol-count check will catch.
            continue;
        }
    }

    // The reader frames each segment exactly once, so queued and decoded are
    // the same count here. Both are filled in so the field keeps the meaning it
    // has in the other two pipelines: segments that went through the pipe.
    stats.total.segments_queued = segments_framed;
    stats.total.segments_decoded = segments_framed;
    stats.total.messages = total_messages;
    stats.total.producer_stalls = reader_stalls;
    stats.total.consumer_stalls = shard_stalls;
    stats.total.wall_nanos = end - start;
    return stats;
}

} // namespace iexfh
