#include "iexfh/stats.hpp"

#include <algorithm>
#include <cmath>

namespace iexfh {

namespace {

using detail::kSubBucketBits;
using detail::kSubBuckets;
using detail::kOctaves;
using detail::kBucketCount;

int bit_width_u64(std::uint64_t v) {
    int w = 0;
    while (v) {
        ++w;
        v >>= 1;
    }
    return w;
}

} // namespace

namespace detail {

// Bucket layout: indices 0..kSubBuckets-1 hold the exact values 0..15. Above
// that, octave o (o >= 0) owns indices (o+1)*kSubBuckets .. (o+1)*kSubBuckets+15
// and covers [16 << o, 32 << o) in steps of 1 << o. Octave 0's range is
// [16, 32) in steps of 1, so it joins onto the exact region with no gap and no
// overlap, and the whole mapping is monotonic in the value.
std::size_t latency_bucket_index(std::int64_t nanos) {
    if (nanos < 0) nanos = 0;
    if (nanos < kSubBuckets) return static_cast<std::size_t>(nanos);
    const int octave = bit_width_u64(static_cast<std::uint64_t>(nanos)) - 1 - kSubBucketBits;
    const std::size_t index =
        static_cast<std::size_t>(octave + 1) * static_cast<std::size_t>(kSubBuckets) +
        static_cast<std::size_t>((nanos >> octave) - kSubBuckets);
    // Anything past the top octave saturates rather than writing out of bounds.
    return index >= kBucketCount ? kBucketCount - 1 : index;
}

std::int64_t latency_bucket_low(std::size_t index) {
    if (index < static_cast<std::size_t>(kSubBuckets)) return static_cast<std::int64_t>(index);
    const int octave = static_cast<int>(index / static_cast<std::size_t>(kSubBuckets)) - 1;
    const std::int64_t sub = static_cast<std::int64_t>(index % static_cast<std::size_t>(kSubBuckets));
    return (static_cast<std::int64_t>(kSubBuckets) + sub) << octave;
}

std::int64_t latency_bucket_high(std::size_t index) {
    if (index < static_cast<std::size_t>(kSubBuckets)) return static_cast<std::int64_t>(index) + 1;
    const int octave = static_cast<int>(index / static_cast<std::size_t>(kSubBuckets)) - 1;
    return latency_bucket_low(index) + (static_cast<std::int64_t>(1) << octave);
}

std::size_t latency_bucket_count() { return kBucketCount; }

} // namespace detail

LatencyHistogram::LatencyHistogram() : buckets_(kBucketCount, 0) {}

std::size_t LatencyHistogram::bucket_index(std::int64_t nanos) const {
    return detail::latency_bucket_index(nanos);
}

std::int64_t LatencyHistogram::bucket_low(std::size_t index) const {
    return detail::latency_bucket_low(index);
}

std::int64_t LatencyHistogram::bucket_high(std::size_t index) const {
    return detail::latency_bucket_high(index);
}

void LatencyHistogram::record(std::int64_t nanos) {
    // A negative latency means the clock went backwards between the two reads.
    // Dropping the sample would quietly shrink the count, so clamp and keep it.
    const std::int64_t value = nanos < 0 ? 0 : nanos;
    ++buckets_[bucket_index(value)];
    // min/max/sum/count track the raw value, so min(), max() and mean() stay
    // exact even though percentile() is bucketed.
    if (count_ == 0) {
        min_ = value;
        max_ = value;
    } else {
        if (value < min_) min_ = value;
        if (value > max_) max_ = value;
    }
    sum_ += value;
    ++count_;
}

double LatencyHistogram::mean() const {
    if (count_ == 0) return 0.0;
    return static_cast<double>(sum_) / static_cast<double>(count_);
}

// Percentiles are approximate: the answer is somewhere inside the bucket that
// holds the true sample, so the worst-case relative error is the bucket width
// over its low bound, 1 / kSubBuckets, about 6.25%. min(), max() and mean() are
// exact, which is why percentile(1) can read slightly below max().
std::int64_t LatencyHistogram::percentile(double q) const {
    if (count_ == 0) return 0;
    if (!(q > 0.0)) q = 0.0;  // also catches NaN
    if (q > 1.0) q = 1.0;

    std::uint64_t target = static_cast<std::uint64_t>(std::ceil(q * static_cast<double>(count_)));
    if (target == 0) target = 1;
    if (target > count_) target = count_;

    std::uint64_t seen = 0;
    for (std::size_t i = 0; i < buckets_.size(); ++i) {
        const std::uint64_t n = buckets_[i];
        if (n == 0) continue;
        if (seen + n >= target) {
            const std::int64_t low = bucket_low(i);
            const std::int64_t width = bucket_high(i) - low;
            // rank is 1..n inside this bucket. Spreading ranks over [low, high)
            // keeps percentile(0) at the bucket's low bound and percentile(1)
            // inside the bucket that holds max().
            const std::uint64_t rank = target - seen;
            const double frac = static_cast<double>(rank - 1) / static_cast<double>(n);
            return low + static_cast<std::int64_t>(static_cast<double>(width) * frac);
        }
        seen += n;
    }
    return max_;
}

void LatencyHistogram::merge(const LatencyHistogram& other) {
    for (std::size_t i = 0; i < buckets_.size(); ++i) buckets_[i] += other.buckets_[i];
    if (other.count_ == 0) {
        // Nothing to fold in. Touching min_/max_ here would reset a populated
        // histogram's min to zero.
        return;
    }
    if (count_ == 0) {
        min_ = other.min_;
        max_ = other.max_;
    } else {
        min_ = std::min(min_, other.min_);
        max_ = std::max(max_, other.max_);
    }
    sum_ += other.sum_;
    count_ += other.count_;
}

void LatencyHistogram::reset() {
    std::fill(buckets_.begin(), buckets_.end(), 0ull);
    count_ = 0;
    sum_ = 0;
    min_ = 0;
    max_ = 0;
}

double RunStats::messages_per_second() const {
    if (wall_nanos <= 0) return 0.0;
    return static_cast<double>(messages) * 1e9 / static_cast<double>(wall_nanos);
}

double RunStats::megabytes_per_second() const {
    if (wall_nanos <= 0) return 0.0;
    // Megabyte here is 1e6 bytes, not 2^20, so the number matches the way link
    // rates are quoted.
    return static_cast<double>(bytes) * 1e3 / static_cast<double>(wall_nanos);
}

} // namespace iexfh
