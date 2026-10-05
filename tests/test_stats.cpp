#include "framework.hpp"
#include "iexfh/stats.hpp"

#include <cmath>
#include <cstdint>

using namespace iexfh;

// iexfh::detail, declared in stats.hpp, is where the bucket layout lives, so
// these tests assert the real formula rather than a copy of it.
namespace {

bool within_relative(double got, double want, double tolerance) {
    if (want == 0.0) return got == 0.0;
    return std::fabs(got - want) / std::fabs(want) <= tolerance;
}

} // namespace

TEST(hist_empty_is_all_zero) {
    LatencyHistogram h;
    CHECK_EQ(h.count(), std::uint64_t(0));
    CHECK_EQ(h.min(), std::int64_t(0));
    CHECK_EQ(h.max(), std::int64_t(0));
    CHECK_EQ(h.mean(), 0.0);
}

TEST(hist_empty_percentiles_are_zero) {
    LatencyHistogram h;
    CHECK_EQ(h.percentile(0.0), std::int64_t(0));
    CHECK_EQ(h.percentile(0.5), std::int64_t(0));
    CHECK_EQ(h.percentile(1.0), std::int64_t(0));
}

TEST(hist_single_sample) {
    LatencyHistogram h;
    h.record(1234);
    CHECK_EQ(h.count(), std::uint64_t(1));
    CHECK_EQ(h.min(), std::int64_t(1234));
    CHECK_EQ(h.max(), std::int64_t(1234));
    CHECK_EQ(h.mean(), 1234.0);
    CHECK(within_relative(static_cast<double>(h.percentile(0.5)), 1234.0, 0.07));
}

TEST(hist_bucket_index_is_monotonic) {
    std::size_t previous = iexfh::detail::latency_bucket_index(0);
    CHECK_EQ(previous, std::size_t(0));
    for (std::int64_t v = 1; v <= 400000; ++v) {
        std::size_t idx = iexfh::detail::latency_bucket_index(v);
        if (idx < previous) {
            CHECK_EQ(idx, previous);  // reports the offending value pair
            return;
        }
        previous = idx;
    }
    CHECK(previous < iexfh::detail::latency_bucket_count());
}

TEST(hist_bucket_bounds_contain_the_value) {
    for (std::int64_t v = 0; v <= 400000; ++v) {
        std::size_t idx = iexfh::detail::latency_bucket_index(v);
        std::int64_t low = iexfh::detail::latency_bucket_low(idx);
        std::int64_t high = iexfh::detail::latency_bucket_high(idx);
        if (!(low <= v && v < high)) {
            CHECK_EQ(low, v);
            return;
        }
    }
    CHECK(true);
}

TEST(hist_buckets_are_contiguous_with_no_gaps) {
    // Bucket i ends exactly where bucket i+1 starts, so no latency can fall
    // between two buckets and none is counted twice.
    const std::size_t n = iexfh::detail::latency_bucket_count();
    for (std::size_t i = 0; i + 1 < n; ++i) {
        std::int64_t high = iexfh::detail::latency_bucket_high(i);
        std::int64_t next_low = iexfh::detail::latency_bucket_low(i + 1);
        if (high != next_low) {
            CHECK_EQ(high, next_low);
            return;
        }
    }
    CHECK(true);
}

TEST(hist_bucket_widths_are_non_decreasing) {
    const std::size_t n = iexfh::detail::latency_bucket_count();
    std::int64_t previous = 1;
    for (std::size_t i = 0; i < n; ++i) {
        std::int64_t width =
            iexfh::detail::latency_bucket_high(i) - iexfh::detail::latency_bucket_low(i);
        if (width < previous) {
            CHECK_EQ(width, previous);
            return;
        }
        previous = width;
    }
    CHECK(true);
}

TEST(hist_small_values_get_their_own_buckets) {
    for (std::int64_t v = 0; v < 16; ++v) {
        CHECK_EQ(iexfh::detail::latency_bucket_index(v), static_cast<std::size_t>(v));
        CHECK_EQ(iexfh::detail::latency_bucket_low(static_cast<std::size_t>(v)), v);
        CHECK_EQ(iexfh::detail::latency_bucket_high(static_cast<std::size_t>(v)), v + 1);
    }
}

TEST(hist_small_values_are_exact_percentiles) {
    LatencyHistogram h;
    for (std::int64_t v = 0; v < 16; ++v) h.record(v);
    // Buckets 0..15 hold a single value each, so these percentiles are exact.
    CHECK_EQ(h.percentile(0.0), std::int64_t(0));
    CHECK_EQ(h.percentile(1.0), std::int64_t(15));
}

TEST(hist_uniform_p50_within_tolerance) {
    LatencyHistogram h;
    for (std::int64_t v = 1; v <= 10000; ++v) h.record(v);
    CHECK_EQ(h.count(), std::uint64_t(10000));
    CHECK(within_relative(static_cast<double>(h.percentile(0.50)), 5000.0, 0.07));
}

TEST(hist_uniform_p90_within_tolerance) {
    LatencyHistogram h;
    for (std::int64_t v = 1; v <= 10000; ++v) h.record(v);
    CHECK(within_relative(static_cast<double>(h.percentile(0.90)), 9000.0, 0.07));
}

TEST(hist_uniform_p99_within_tolerance) {
    LatencyHistogram h;
    for (std::int64_t v = 1; v <= 10000; ++v) h.record(v);
    CHECK(within_relative(static_cast<double>(h.percentile(0.99)), 9900.0, 0.07));
}

TEST(hist_uniform_p999_within_tolerance) {
    LatencyHistogram h;
    for (std::int64_t v = 1; v <= 10000; ++v) h.record(v);
    CHECK(within_relative(static_cast<double>(h.percentile(0.999)), 9990.0, 0.07));
}

TEST(hist_uniform_percentiles_are_ordered) {
    LatencyHistogram h;
    for (std::int64_t v = 1; v <= 10000; ++v) h.record(v);
    CHECK(h.percentile(0.50) <= h.percentile(0.90));
    CHECK(h.percentile(0.90) <= h.percentile(0.99));
    CHECK(h.percentile(0.99) <= h.percentile(0.999));
    CHECK(h.percentile(0.999) <= h.percentile(1.0));
}

TEST(hist_constant_distribution_has_one_value_everywhere) {
    LatencyHistogram h;
    for (int i = 0; i < 500; ++i) h.record(7);
    // 7 sits in an exact bucket, so every percentile is exactly 7.
    CHECK_EQ(h.percentile(0.0), std::int64_t(7));
    CHECK_EQ(h.percentile(0.5), std::int64_t(7));
    CHECK_EQ(h.percentile(0.99), std::int64_t(7));
    CHECK_EQ(h.percentile(1.0), std::int64_t(7));
    CHECK_EQ(h.min(), std::int64_t(7));
    CHECK_EQ(h.max(), std::int64_t(7));
    CHECK_EQ(h.mean(), 7.0);
}

TEST(hist_large_constant_distribution_stays_in_its_bucket) {
    LatencyHistogram h;
    for (int i = 0; i < 100; ++i) h.record(4096);
    std::size_t idx = iexfh::detail::latency_bucket_index(4096);
    std::int64_t low = iexfh::detail::latency_bucket_low(idx);
    std::int64_t high = iexfh::detail::latency_bucket_high(idx);
    CHECK(h.percentile(0.0) >= low);
    CHECK(h.percentile(1.0) < high);
}

TEST(hist_negative_input_is_clamped_and_counted) {
    LatencyHistogram h;
    h.record(-500);
    // A backwards clock is a real failure mode, so the sample is kept at 0
    // rather than dropped, which would make count() disagree with the message
    // count.
    CHECK_EQ(h.count(), std::uint64_t(1));
    CHECK_EQ(h.min(), std::int64_t(0));
    CHECK_EQ(h.max(), std::int64_t(0));
    CHECK_EQ(h.mean(), 0.0);
    CHECK_EQ(h.percentile(0.5), std::int64_t(0));
}

TEST(hist_negative_input_mixed_with_positive) {
    LatencyHistogram h;
    h.record(-1);
    h.record(10);
    CHECK_EQ(h.count(), std::uint64_t(2));
    CHECK_EQ(h.min(), std::int64_t(0));
    CHECK_EQ(h.max(), std::int64_t(10));
    CHECK_EQ(h.mean(), 5.0);
}

TEST(hist_huge_input_saturates_into_last_bucket) {
    LatencyHistogram h;
    const std::int64_t huge = std::int64_t(1) << 60;
    h.record(huge);
    CHECK_EQ(h.count(), std::uint64_t(1));
    // min/max stay raw, so they are exact even though the bucket saturated.
    CHECK_EQ(h.max(), huge);
    std::size_t last = iexfh::detail::latency_bucket_count() - 1;
    CHECK_EQ(iexfh::detail::latency_bucket_index(huge), last);
    CHECK_EQ(h.percentile(1.0), iexfh::detail::latency_bucket_low(last));
}

TEST(hist_min_max_mean_are_exact) {
    LatencyHistogram h;
    h.record(3);
    h.record(1000000007);
    h.record(5);
    CHECK_EQ(h.count(), std::uint64_t(3));
    CHECK_EQ(h.min(), std::int64_t(3));
    CHECK_EQ(h.max(), std::int64_t(1000000007));
    CHECK(within_relative(h.mean(), 1000000015.0 / 3.0, 1e-12));
}

TEST(hist_p100_is_within_one_bucket_width_of_max) {
    LatencyHistogram h;
    for (std::int64_t v = 1; v <= 10000; ++v) h.record(v);
    // percentile() answers from buckets while max() is the raw value, so p100
    // can read below max(). The guarantee is only that it lands in the bucket
    // that holds max(), i.e. inside one bucket width.
    std::size_t idx = iexfh::detail::latency_bucket_index(h.max());
    std::int64_t width =
        iexfh::detail::latency_bucket_high(idx) - iexfh::detail::latency_bucket_low(idx);
    std::int64_t p100 = h.percentile(1.0);
    CHECK(p100 >= iexfh::detail::latency_bucket_low(idx));
    CHECK(p100 < iexfh::detail::latency_bucket_high(idx));
    // Absolute difference on purpose: p100 can land either side of max() inside
    // the bucket, so an unsigned-style one-sided check would pass for free.
    CHECK((p100 > h.max() ? p100 - h.max() : h.max() - p100) < width);
}

TEST(hist_percentile_zero_is_at_or_below_min) {
    LatencyHistogram h;
    for (std::int64_t v = 100; v <= 200; ++v) h.record(v);
    std::size_t idx = iexfh::detail::latency_bucket_index(h.min());
    CHECK_EQ(h.percentile(0.0), iexfh::detail::latency_bucket_low(idx));
    CHECK(h.percentile(0.0) <= h.min());
}

TEST(hist_percentile_clamps_q_below_zero) {
    LatencyHistogram h;
    for (std::int64_t v = 100; v <= 200; ++v) h.record(v);
    CHECK_EQ(h.percentile(-5.0), h.percentile(0.0));
}

TEST(hist_percentile_clamps_q_above_one) {
    LatencyHistogram h;
    for (std::int64_t v = 100; v <= 200; ++v) h.record(v);
    CHECK_EQ(h.percentile(42.0), h.percentile(1.0));
}

TEST(hist_merge_two_populated) {
    LatencyHistogram a;
    LatencyHistogram b;
    a.record(10);
    a.record(30);
    b.record(5);
    b.record(90);
    a.merge(b);
    CHECK_EQ(a.count(), std::uint64_t(4));
    CHECK_EQ(a.min(), std::int64_t(5));
    CHECK_EQ(a.max(), std::int64_t(90));
    CHECK(within_relative(a.mean(), 135.0 / 4.0, 1e-12));
}

TEST(hist_merge_leaves_source_untouched) {
    LatencyHistogram a;
    LatencyHistogram b;
    a.record(10);
    b.record(5);
    a.merge(b);
    CHECK_EQ(b.count(), std::uint64_t(1));
    CHECK_EQ(b.min(), std::int64_t(5));
    CHECK_EQ(b.max(), std::int64_t(5));
}

TEST(hist_merge_empty_into_populated_keeps_min) {
    LatencyHistogram a;
    LatencyHistogram empty;
    a.record(400);
    a.record(900);
    a.merge(empty);
    CHECK_EQ(a.count(), std::uint64_t(2));
    // The regression this guards: folding in an all-zero histogram must not
    // pull min down to 0.
    CHECK_EQ(a.min(), std::int64_t(400));
    CHECK_EQ(a.max(), std::int64_t(900));
    CHECK_EQ(a.mean(), 650.0);
}

TEST(hist_merge_populated_into_empty) {
    LatencyHistogram a;
    LatencyHistogram b;
    b.record(400);
    b.record(900);
    a.merge(b);
    CHECK_EQ(a.count(), std::uint64_t(2));
    CHECK_EQ(a.min(), std::int64_t(400));
    CHECK_EQ(a.max(), std::int64_t(900));
    CHECK_EQ(a.mean(), 650.0);
    CHECK(within_relative(static_cast<double>(a.percentile(1.0)), 900.0, 0.07));
}

TEST(hist_merge_empty_into_empty) {
    LatencyHistogram a;
    LatencyHistogram b;
    a.merge(b);
    CHECK_EQ(a.count(), std::uint64_t(0));
    CHECK_EQ(a.min(), std::int64_t(0));
    CHECK_EQ(a.max(), std::int64_t(0));
    CHECK_EQ(a.percentile(0.5), std::int64_t(0));
}

TEST(hist_merge_preserves_bucket_contents) {
    LatencyHistogram a;
    LatencyHistogram b;
    for (int i = 0; i < 10; ++i) a.record(3);
    for (int i = 0; i < 10; ++i) b.record(12);
    a.merge(b);
    CHECK_EQ(a.count(), std::uint64_t(20));
    CHECK_EQ(a.percentile(0.25), std::int64_t(3));
    CHECK_EQ(a.percentile(1.0), std::int64_t(12));
}

TEST(hist_reset_zeroes_everything) {
    LatencyHistogram h;
    for (std::int64_t v = 1; v <= 1000; ++v) h.record(v);
    h.reset();
    CHECK_EQ(h.count(), std::uint64_t(0));
    CHECK_EQ(h.min(), std::int64_t(0));
    CHECK_EQ(h.max(), std::int64_t(0));
    CHECK_EQ(h.mean(), 0.0);
    CHECK_EQ(h.percentile(0.5), std::int64_t(0));
}

TEST(hist_reset_then_record_again) {
    LatencyHistogram h;
    h.record(99999);
    h.reset();
    h.record(42);
    CHECK_EQ(h.count(), std::uint64_t(1));
    CHECK_EQ(h.min(), std::int64_t(42));
    CHECK_EQ(h.max(), std::int64_t(42));
}

TEST(hist_worst_case_relative_error_is_under_one_sixteenth) {
    // Every returned percentile lies inside the bucket holding the true sample,
    // so the bound is bucket width over bucket low, which is 1/16.
    LatencyHistogram h;
    for (std::int64_t v = 1; v <= 100000; ++v) h.record(v);
    double worst = 0.0;
    for (int i = 1; i <= 99; ++i) {
        double q = i / 100.0;
        double truth = static_cast<double>(std::int64_t(std::ceil(q * 100000.0)));
        double got = static_cast<double>(h.percentile(q));
        double err = std::fabs(got - truth) / truth;
        if (err > worst) worst = err;
    }
    CHECK(worst <= 1.0 / 16.0);
}

TEST(runstats_rates_for_a_normal_run) {
    RunStats s;
    s.messages = 2000000;
    s.bytes = 40000000;
    s.wall_nanos = 1000000000;  // one second
    CHECK(within_relative(s.messages_per_second(), 2000000.0, 1e-12));
    // Megabyte is 1e6 bytes here, so 40 MB in one second is 40 MB/s.
    CHECK(within_relative(s.megabytes_per_second(), 40.0, 1e-12));
}

TEST(runstats_rates_scale_with_wall_time) {
    RunStats s;
    s.messages = 1000;
    s.bytes = 1000000;
    s.wall_nanos = 2000000000;  // two seconds
    CHECK(within_relative(s.messages_per_second(), 500.0, 1e-12));
    CHECK(within_relative(s.megabytes_per_second(), 0.5, 1e-12));
}

TEST(runstats_zero_wall_time_gives_zero) {
    RunStats s;
    s.messages = 1000;
    s.bytes = 1000000;
    s.wall_nanos = 0;
    CHECK_EQ(s.messages_per_second(), 0.0);
    CHECK_EQ(s.megabytes_per_second(), 0.0);
}

TEST(runstats_negative_wall_time_gives_zero) {
    RunStats s;
    s.messages = 1000;
    s.bytes = 1000000;
    s.wall_nanos = -5;
    CHECK_EQ(s.messages_per_second(), 0.0);
    CHECK_EQ(s.megabytes_per_second(), 0.0);
}

TEST(runstats_zero_counts_give_zero_rates) {
    RunStats s;
    s.wall_nanos = 1000000000;
    CHECK_EQ(s.messages_per_second(), 0.0);
    CHECK_EQ(s.megabytes_per_second(), 0.0);
}
