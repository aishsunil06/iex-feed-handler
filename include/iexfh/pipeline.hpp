// A two-thread replay pipeline: one thread frames segments and hands them off,
// the other decodes DEEP messages and applies them to the book.
//
// This is the shape a real feed handler takes. The thread reading the socket
// must never block on anything, because the kernel's receive buffer is finite
// and a stall there drops market data that is not coming back. So the reader
// does the minimum (frame the segment, hand off the bytes) and everything else
// happens downstream.
//
// The queue between them is single-producer single-consumer, which is the one
// case where a lock-free ring is both simple enough to reason about and
// genuinely worth it over a mutex.
#ifndef IEXFH_PIPELINE_HPP
#define IEXFH_PIPELINE_HPP

#include "iexfh/types.hpp"
#include "iexfh/book.hpp"
#include "iexfh/stats.hpp"

#include <atomic>
#include <cstddef>
#include <vector>

namespace iexfh {

// One segment handed from the reader to the decoder. The bytes are borrowed,
// not copied, so the backing store has to outlive the pipeline. `enqueued_ns`
// is set by the producer and read by the consumer, which is what makes the
// queue handoff latency measurable.
struct SegmentRef {
    const std::uint8_t* data = nullptr;
    std::uint32_t size = 0;
    std::int64_t enqueued_ns = 0;
};

// Lock-free single-producer single-consumer ring. Capacity must be a power of
// two so the wrap is a mask rather than a modulo. One slot is always left empty
// so full and empty are distinguishable without a separate count, which would
// need its own synchronisation.
//
// Correctness rests on exactly two things: only one thread ever calls try_push
// and only one ever calls try_pop, and the head and tail are published with
// release stores and observed with acquire loads. Nothing else is needed, and
// adding a mutex here would cost more than the queue saves.
template <typename T>
class SpscRing {
public:
    explicit SpscRing(std::size_t capacity_pow2);

    // False when the ring is full. Never blocks.
    bool try_push(const T& value);
    // False when the ring is empty. Never blocks.
    bool try_pop(T& out);

    bool empty() const;
    std::size_t capacity() const { return slots_.size() - 1; }

private:
    std::vector<T> slots_;
    std::size_t mask_ = 0;
    // Padded apart so the producer's write to head_ does not invalidate the
    // cache line the consumer is reading tail_ from, and the other way round.
    alignas(64) std::atomic<std::size_t> head_{0};  // next slot to write
    alignas(64) std::atomic<std::size_t> tail_{0};  // next slot to read
};

struct PipelineStats {
    std::uint64_t segments_queued = 0;
    std::uint64_t segments_decoded = 0;
    std::uint64_t messages = 0;

    // Times the producer found the ring full and had to wait for the consumer.
    // A non-zero count here says the decoder is the bottleneck, which is the
    // thing you actually want to know.
    std::uint64_t producer_stalls = 0;
    // Times the consumer found the ring empty, so the reader is the bottleneck.
    std::uint64_t consumer_stalls = 0;

    std::int64_t wall_nanos = 0;

    // Enqueue to dequeue, in nanoseconds. Only populated when the pipeline is
    // run with handoff measurement on, because timestamping every segment costs
    // more than the handoff itself.
    LatencyHistogram handoff;

    double messages_per_second() const;
};

// Replays `segments` through the two-thread pipeline, applying every decoded
// message to `books`. `ring_capacity_pow2` sizes the queue between the threads.
//
// The result must be identical to decoding the same segments on one thread, in
// the same order, which is what tests/test_pipeline.cpp asserts. Threading here
// buys throughput, not a different answer.
//
// This is the naive version, one segment per queue operation. It is kept as the
// baseline the other two are measured against, because it loses to a single
// thread and the reason it loses is the whole point of the comparison.
PipelineStats run_threaded_replay(
    const std::vector<std::vector<std::uint8_t>>& segments,
    int repeat,
    std::size_t ring_capacity_pow2,
    bool measure_handoff,
    BookManager& books);

// A run of consecutive segments handed across as one queue operation, so the
// atomic store and the full-ring check amortise over `count` segments instead
// of being paid for each one. Indices point into the caller's segment vector,
// so nothing is copied.
struct SegmentRange {
    std::uint32_t first = 0;
    std::uint32_t count = 0;
    std::int64_t enqueued_ns = 0;
};

// Same two threads, same work, batched handoff. `segments_per_batch` is clamped
// to at least 1.
PipelineStats run_batched_replay(
    const std::vector<std::vector<std::uint8_t>>& segments,
    int repeat,
    std::size_t ring_capacity_pow2,
    std::size_t segments_per_batch,
    bool measure_handoff,
    BookManager& books);

// One borrowed DEEP message body, as routed from the reader to a shard.
struct MessageRef {
    const std::uint8_t* data = nullptr;
    std::uint32_t size = 0;
};

// Messages bound for the same shard, batched for the same reason SegmentRange
// is. Sized so a batch stays well inside a few cache lines times the count.
constexpr std::size_t kMessagesPerBatch = 32;

struct MessageBatch {
    MessageRef items[kMessagesPerBatch];
    std::uint32_t count = 0;
    std::int64_t enqueued_ns = 0;
};

struct ShardedStats {
    PipelineStats total;
    // Messages routed to each shard. A wildly uneven split means the symbol
    // hash is doing a bad job and the slowest shard sets the pace.
    std::vector<std::uint64_t> per_shard_messages;
    std::size_t shard_count = 0;

    // Slowest shard's message count over the mean, so 1.0 is a perfect split.
    // Anything much above that caps the speedup no matter how many cores exist.
    double worst_shard_imbalance() const;
};

// Replays `segments` with the book sharded by symbol across `shard_count`
// threads. The reader frames each segment, reads the 8-byte symbol at its fixed
// offset to pick a shard, and routes the message body there. Each shard thread
// does the full decode and owns a disjoint set of symbols, so no book is ever
// touched by two threads.
//
// Correctness rests on two facts. Messages for one symbol all hash to the same
// shard, so per-symbol ordering survives. And symbols are independent of each
// other in a price level book, so interleaving across shards cannot matter.
// Messages with no symbol (system events) go to shard 0.
//
// `merged` receives every shard's book afterwards and must be empty going in.
ShardedStats run_sharded_replay(
    const std::vector<std::vector<std::uint8_t>>& segments,
    int repeat,
    std::size_t shard_count,
    std::size_t ring_capacity_pow2,
    bool measure_handoff,
    BookManager& merged);

// Which shard a symbol belongs to. Exposed so the tests can assert the routing
// is stable and that the merge really does see disjoint symbol sets.
std::size_t shard_for(const Symbol& symbol, std::size_t shard_count);

} // namespace iexfh

#endif
