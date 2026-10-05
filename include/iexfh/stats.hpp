// Latency and throughput accounting for the feed handler.
#ifndef IEXFH_STATS_HPP
#define IEXFH_STATS_HPP

#include "iexfh/types.hpp"
#include <cstdint>
#include <vector>

namespace iexfh {

// Bucket layout for LatencyHistogram, kept out here as the single definition so
// the histogram and its invariant tests measure the same thing. 16 buckets per
// power of two bounds the percentile error at 1/kSubBuckets, about 6.25%, while
// the whole histogram stays a few kilobytes and allocates nothing after
// construction.
namespace detail {

constexpr int kSubBucketBits = 4;
constexpr int kSubBuckets = 1 << kSubBucketBits;
constexpr int kOctaves = 40;                  // up to roughly 1e12 ns
constexpr std::size_t kBucketCount =
    static_cast<std::size_t>(kSubBuckets) * static_cast<std::size_t>(kOctaves);

std::size_t latency_bucket_index(std::int64_t nanos);
std::int64_t latency_bucket_low(std::size_t index);
std::int64_t latency_bucket_high(std::size_t index);
std::size_t latency_bucket_count();

} // namespace detail

// Fixed-bucket histogram over nanosecond latencies. Percentiles are approximate
// to within one bucket width; count, min, max and mean are exact. Note that
// percentile(1) can land slightly ABOVE max(), because it interpolates to the
// top of the bucket max() falls in.
class LatencyHistogram {
public:
    LatencyHistogram();

    void record(std::int64_t nanos);

    std::uint64_t count() const { return count_; }
    std::int64_t min() const { return count_ ? min_ : 0; }
    std::int64_t max() const { return count_ ? max_ : 0; }
    double mean() const;

    // Linear interpolation inside the containing bucket. `q` is in [0, 1].
    std::int64_t percentile(double q) const;

    void merge(const LatencyHistogram& other);
    void reset();

private:
    std::size_t bucket_index(std::int64_t nanos) const;
    std::int64_t bucket_low(std::size_t index) const;
    std::int64_t bucket_high(std::size_t index) const;

    std::vector<std::uint64_t> buckets_;
    std::uint64_t count_ = 0;
    std::int64_t sum_ = 0;
    std::int64_t min_ = 0;
    std::int64_t max_ = 0;
};

// Everything the handler reports at the end of a run.
struct RunStats {
    std::uint64_t packets = 0;
    std::uint64_t segments = 0;
    std::uint64_t messages = 0;
    std::uint64_t book_updates = 0;
    std::uint64_t trades = 0;
    std::uint64_t decode_errors = 0;
    std::uint64_t segment_errors = 0;
    std::uint64_t bytes = 0;
    std::int64_t  wall_nanos = 0;

    double messages_per_second() const;
    double megabytes_per_second() const;
};

} // namespace iexfh

#endif
