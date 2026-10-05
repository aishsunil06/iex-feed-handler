// iexfh: replay an IEX DEEP capture, build the book, report throughput and
// latency percentiles.
//
// The capture is loaded into memory before the timed run so the numbers measure
// the decode and book path rather than the speed of the disk underneath it.

#include "iexfh/pcap.hpp"
#include "iexfh/iextp.hpp"
#include "iexfh/deep.hpp"
#include "iexfh/book.hpp"
#include "iexfh/stats.hpp"
#include "iexfh/pipeline.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

using namespace iexfh;

struct Options {
    std::string pcap_path;
    std::size_t depth = 5;
    int repeat = 1;
    bool json = false;
    bool quiet = false;
    bool threaded = false;
    std::size_t ring = 1024;
    std::size_t batch = 0;
    std::size_t shards = 0;
    std::vector<std::string> symbol_filter;
};

void print_usage() {
    std::fprintf(stderr,
        "usage: iexfh --pcap FILE [options]\n"
        "\n"
        "  --pcap FILE      libpcap capture of IEX-TP/DEEP traffic (required)\n"
        "  --depth N        book levels to print per side (default 5)\n"
        "  --repeat N       replay the in-memory capture N times, for throughput\n"
        "  --threaded       two threads, one segment per handoff (the slow baseline)\n"
        "  --batch N        two threads, N segments per handoff\n"
        "  --shards N       book sharded by symbol across N decoder threads\n"
        "  --ring N         queue slots per thread pair (default 1024)\n"
        "  --symbols CSV    restrict the printed book to these symbols\n"
        "  --json           emit a machine-readable summary instead of a report\n"
        "  --quiet          summary only, no per-symbol book\n");
}

std::vector<std::string> split_csv(const std::string& text) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t comma = text.find(',', start);
        if (comma == std::string::npos) {
            if (start < text.size()) out.push_back(text.substr(start));
            break;
        }
        if (comma > start) out.push_back(text.substr(start, comma - start));
        start = comma + 1;
    }
    return out;
}

bool parse_options(int argc, char** argv, Options& opts) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto next = [&](const char* name) -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "iexfh: %s needs a value\n", name);
                return nullptr;
            }
            return argv[++i];
        };
        if (arg == "--pcap") {
            const char* v = next("--pcap");
            if (!v) return false;
            opts.pcap_path = v;
        } else if (arg == "--depth") {
            const char* v = next("--depth");
            if (!v) return false;
            opts.depth = static_cast<std::size_t>(std::strtoul(v, nullptr, 10));
        } else if (arg == "--repeat") {
            const char* v = next("--repeat");
            if (!v) return false;
            opts.repeat = std::atoi(v);
            if (opts.repeat < 1) opts.repeat = 1;
        } else if (arg == "--symbols") {
            const char* v = next("--symbols");
            if (!v) return false;
            opts.symbol_filter = split_csv(v);
        } else if (arg == "--threaded") {
            opts.threaded = true;
        } else if (arg == "--batch") {
            const char* v = next("--batch");
            if (!v) return false;
            opts.batch = static_cast<std::size_t>(std::strtoul(v, nullptr, 10));
            if (opts.batch < 1) opts.batch = 1;
        } else if (arg == "--shards") {
            const char* v = next("--shards");
            if (!v) return false;
            opts.shards = static_cast<std::size_t>(std::strtoul(v, nullptr, 10));
            if (opts.shards < 1) opts.shards = 1;
        } else if (arg == "--ring") {
            const char* v = next("--ring");
            if (!v) return false;
            opts.ring = static_cast<std::size_t>(std::strtoul(v, nullptr, 10));
            if (opts.ring < 2) opts.ring = 2;
        } else if (arg == "--json") {
            opts.json = true;
        } else if (arg == "--quiet") {
            opts.quiet = true;
        } else if (arg == "-h" || arg == "--help") {
            print_usage();
            return false;
        } else {
            std::fprintf(stderr, "iexfh: unknown option %s\n", arg.c_str());
            return false;
        }
    }
    if (opts.pcap_path.empty()) {
        print_usage();
        return false;
    }
    return true;
}

const char* pcap_error_text(PcapError e) {
    switch (e) {
        case PcapError::Ok: return "ok";
        case PcapError::EndOfFile: return "end of file";
        case PcapError::CannotOpen: return "cannot open file";
        case PcapError::BadMagic: return "not a libpcap file";
        case PcapError::UnsupportedLinkType: return "unsupported link type";
        case PcapError::TruncatedHeader: return "truncated header";
        case PcapError::TruncatedPacket: return "truncated packet";
        case PcapError::NotUdp: return "not udp";
    }
    return "unknown";
}

// Each captured segment, copied once so the timed loop never touches the file.
std::vector<std::vector<std::uint8_t>> load_segments(const std::string& path,
                                                     PcapError& err,
                                                     std::uint64_t& skipped) {
    std::vector<std::vector<std::uint8_t>> segments;
    PcapReader reader;
    err = reader.open(path);
    if (err != PcapError::Ok) return segments;

    PcapPacket packet;
    while (true) {
        PcapError e = reader.next_packet(packet);
        if (e == PcapError::EndOfFile) break;
        if (e != PcapError::Ok) { err = e; break; }
        segments.emplace_back(packet.payload.data,
                              packet.payload.data + packet.payload.size);
    }
    skipped = reader.packets_skipped();
    return segments;
}

std::string price_text(Price p) {
    // Prices arrive as 1/10000 dollar. Formatting by hand keeps the output
    // exact; going through a double would round the fourth decimal.
    bool negative = p < 0;
    std::int64_t units = negative ? -p : p;
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%s%lld.%04lld",
                  negative ? "-" : "",
                  static_cast<long long>(units / kPriceScale),
                  static_cast<long long>(units % kPriceScale));
    return buf;
}

bool wanted(const Options& opts, const Symbol& s) {
    if (opts.symbol_filter.empty()) return true;
    std::string text = s.str();
    return std::find(opts.symbol_filter.begin(), opts.symbol_filter.end(), text)
           != opts.symbol_filter.end();
}

// What the clock itself can and cannot see. Handling one DEEP message costs
// tens of nanoseconds, which is the same order as a steady_clock read, so a
// per-message latency figure means little without these two numbers beside it.
// `overhead_ns` is the median cost of a read, usually 0 because two back-to-back
// reads land in the same tick. `tick_ns` is the smallest non-zero gap seen
// between reads, which is the real resolution floor.
struct ClockProbe {
    std::int64_t overhead_ns = 0;
    std::int64_t tick_ns = 0;
};

ClockProbe measure_clock(int samples) {
    using clock = std::chrono::steady_clock;
    LatencyHistogram overhead;
    std::int64_t smallest_nonzero = 0;
    for (int i = 0; i < samples; ++i) {
        const auto a = clock::now();
        const auto b = clock::now();
        const std::int64_t delta =
            std::chrono::duration_cast<std::chrono::nanoseconds>(b - a).count();
        overhead.record(delta);
        if (delta > 0 && (smallest_nonzero == 0 || delta < smallest_nonzero)) {
            smallest_nonzero = delta;
        }
    }
    ClockProbe probe;
    probe.overhead_ns = overhead.percentile(0.50);
    probe.tick_ns = smallest_nonzero;
    return probe;
}

// Threading is supposed to buy throughput, not a different answer. The test
// suite asserts this, but checking it again at runtime on whatever capture the
// user actually passed costs one extra pass and is worth having.
bool books_match(const BookManager& a, const BookManager& b) {
    if (a.symbol_count() != b.symbol_count()) return false;
    if (a.updates_applied() != b.updates_applied()) return false;
    if (a.trades_seen() != b.trades_seen()) return false;
    std::vector<Symbol> syms = a.symbols();
    if (syms != b.symbols()) return false;
    for (const Symbol& sym : syms) {
        const OrderBook* left = a.find(sym);
        const OrderBook* right = b.find(sym);
        if (!left || !right) return false;
        if (left->bid_levels() != right->bid_levels()) return false;
        if (left->ask_levels() != right->ask_levels()) return false;
        Level la, lb;
        const bool have_a = left->best_bid(la);
        const bool have_b = right->best_bid(lb);
        if (have_a != have_b) return false;
        if (have_a && (la.price != lb.price || la.size != lb.size)) return false;
        const bool ask_a = left->best_ask(la);
        const bool ask_b = right->best_ask(lb);
        if (ask_a != ask_b) return false;
        if (ask_a && (la.price != lb.price || la.size != lb.size)) return false;
    }
    return true;
}

void print_pipeline(const Options& opts, const PipelineStats& pipe,
                    bool matched, double single_threaded_rate,
                    const ShardedStats* sharded) {
    if (sharded) {
        std::printf("\nsymbol-sharded pipeline\n");
        std::printf("  %zu decoder threads, ring %zu slots\n",
                    sharded->shard_count, opts.ring);
    } else if (opts.batch > 0) {
        std::printf("\nreader/decoder pipeline, batched\n");
        std::printf("  %zu segments per handoff, ring %zu slots\n", opts.batch,
                    opts.ring);
    } else {
        std::printf("\nreader/decoder pipeline, one segment per handoff\n");
        std::printf("  ring %zu slots\n", opts.ring);
    }
    std::printf("  %.0f msg/s", pipe.messages_per_second());
    if (single_threaded_rate > 0.0) {
        std::printf("  (%.2fx single-threaded)",
                    pipe.messages_per_second() / single_threaded_rate);
    }
    std::printf("\n");
    if (sharded) {
        std::printf("  messages per shard:");
        for (std::uint64_t n : sharded->per_shard_messages) {
            std::printf(" %llu", static_cast<unsigned long long>(n));
        }
        std::printf("\n  worst shard carries %.3fx the mean, which caps the\n"
                    "  best possible speedup at %.2fx no matter the core count\n",
                    sharded->worst_shard_imbalance(),
                    sharded->worst_shard_imbalance() > 0.0
                        ? static_cast<double>(sharded->shard_count) /
                              sharded->worst_shard_imbalance()
                        : 0.0);
    }
    // These counts are not comparable between the one-per-handoff pipeline and
    // the other two. The first yields after a single failed push, so its count
    // is roughly a syscall count. The others spin a bounded number of times
    // before yielding, so every retry counts and the totals run far higher for
    // the same work. What matters is the ratio between the two, which says
    // which side is behind.
    std::printf("  reader stalled %llu times (ring full, decoders behind)\n",
                static_cast<unsigned long long>(pipe.producer_stalls));
    std::printf("  decoders stalled %llu times (ring empty, reader behind)\n",
                static_cast<unsigned long long>(pipe.consumer_stalls));
    if (pipe.handoff.count() > 0) {
        std::printf("  handoff latency p50 %lld  p99 %lld  max %lld ns\n",
                    static_cast<long long>(pipe.handoff.percentile(0.50)),
                    static_cast<long long>(pipe.handoff.percentile(0.99)),
                    static_cast<long long>(pipe.handoff.max()));
    }
    std::printf("  book identical to the single-threaded decode: %s\n",
                matched ? "yes" : "NO");
}

void print_report(const Options& opts, const RunStats& stats,
                  const LatencyHistogram& hist, const BookManager& books,
                  const SequenceTracker& seq, std::uint64_t skipped_packets,
                  const ClockProbe& clock_probe, std::int64_t total_nanos) {
    std::printf("capture        %s\n", opts.pcap_path.c_str());
    std::printf("packets        %llu (%llu non-UDP skipped)\n",
                static_cast<unsigned long long>(stats.packets),
                static_cast<unsigned long long>(skipped_packets));
    std::printf("segments       %llu\n",
                static_cast<unsigned long long>(stats.segments));
    std::printf("messages       %llu\n",
                static_cast<unsigned long long>(stats.messages));
    std::printf("book updates   %llu\n",
                static_cast<unsigned long long>(stats.book_updates));
    std::printf("trades         %llu\n",
                static_cast<unsigned long long>(stats.trades));
    std::printf("symbols        %zu\n", books.symbol_count());
    std::printf("decode errors  %llu\n",
                static_cast<unsigned long long>(stats.decode_errors));
    std::printf("segment errors %llu\n",
                static_cast<unsigned long long>(stats.segment_errors));
    std::printf("crossed books  %llu\n",
                static_cast<unsigned long long>(books.crossed_books_observed()));
    std::printf("sequence gaps  %lld (%lld messages lost, %lld duplicates)\n",
                static_cast<long long>(seq.total_gaps()),
                static_cast<long long>(seq.total_messages_lost()),
                static_cast<long long>(seq.total_duplicates()));
    std::printf("\n");
    std::printf("throughput, uninstrumented\n");
    std::printf("  %.3f ms over %d replay pass%s, %.3f ms per pass\n",
                total_nanos / 1e6, opts.repeat, opts.repeat == 1 ? "" : "es",
                stats.wall_nanos / 1e6);
    std::printf("  %.0f msg/s, %.1f MB/s, %.1f ns/msg\n",
                stats.messages_per_second(), stats.megabytes_per_second(),
                stats.messages ? static_cast<double>(stats.wall_nanos) /
                                     static_cast<double>(stats.messages)
                               : 0.0);
    std::printf("\n");
    std::printf("per-message handling latency, nanoseconds\n");
    std::printf("  clock: %lld ns median read overhead, %lld ns tick\n",
                static_cast<long long>(clock_probe.overhead_ns),
                static_cast<long long>(clock_probe.tick_ns));
    std::printf("  samples %llu  min %lld  mean %.0f  max %lld\n",
                static_cast<unsigned long long>(hist.count()),
                static_cast<long long>(hist.min()), hist.mean(),
                static_cast<long long>(hist.max()));
    std::printf("  p50 %lld  p90 %lld  p99 %lld  p99.9 %lld\n",
                static_cast<long long>(hist.percentile(0.50)),
                static_cast<long long>(hist.percentile(0.90)),
                static_cast<long long>(hist.percentile(0.99)),
                static_cast<long long>(hist.percentile(0.999)));
    if (clock_probe.tick_ns > 0 &&
        hist.percentile(0.50) <= clock_probe.tick_ns) {
        std::printf("  p50 sits inside one clock tick, so everything below p90\n"
                    "  here is quantisation rather than signal. The ns/msg\n"
                    "  figure above is the usable per-message number.\n");
    }

    if (opts.quiet) return;

    std::printf("\nfinal book\n");
    for (const Symbol& sym : books.symbols()) {
        if (!wanted(opts, sym)) continue;
        const OrderBook* book = books.find(sym);
        if (!book) continue;
        std::vector<Level> bid_levels = book->bids(opts.depth);
        std::vector<Level> ask_levels = book->asks(opts.depth);
        Price spread = 0;
        bool have_spread = book->spread(spread);
        std::printf("\n  %-8s %zu bid levels, %zu ask levels",
                    sym.str().c_str(), book->bid_levels(), book->ask_levels());
        if (have_spread) std::printf(", spread %s", price_text(spread).c_str());
        if (book->crossed()) std::printf(", CROSSED");
        std::printf("\n");
        std::printf("    %12s %10s   %12s %10s\n", "bid px", "bid sz",
                    "ask px", "ask sz");
        std::size_t rows = std::max(bid_levels.size(), ask_levels.size());
        for (std::size_t i = 0; i < rows; ++i) {
            std::string bp = i < bid_levels.size()
                                 ? price_text(bid_levels[i].price) : "";
            std::string bs = i < bid_levels.size()
                                 ? std::to_string(bid_levels[i].size) : "";
            std::string ap = i < ask_levels.size()
                                 ? price_text(ask_levels[i].price) : "";
            std::string as = i < ask_levels.size()
                                 ? std::to_string(ask_levels[i].size) : "";
            std::printf("    %12s %10s   %12s %10s\n", bp.c_str(), bs.c_str(),
                        ap.c_str(), as.c_str());
        }
    }
    std::printf("\n");
}

// Deliberately hand-rolled rather than pulled from a library: the whole project
// is dependency free, and the consumer is tools/verify_run.py, which only needs
// these fields.
void print_json(const Options& opts, const RunStats& stats,
                const LatencyHistogram& hist, const BookManager& books,
                const SequenceTracker& seq, const ClockProbe& clock_probe) {
    std::printf("{\n");
    std::printf("  \"capture\": \"%s\",\n", opts.pcap_path.c_str());
    std::printf("  \"packets\": %llu,\n",
                static_cast<unsigned long long>(stats.packets));
    std::printf("  \"segments\": %llu,\n",
                static_cast<unsigned long long>(stats.segments));
    std::printf("  \"messages\": %llu,\n",
                static_cast<unsigned long long>(stats.messages));
    std::printf("  \"book_updates\": %llu,\n",
                static_cast<unsigned long long>(stats.book_updates));
    std::printf("  \"trades\": %llu,\n",
                static_cast<unsigned long long>(stats.trades));
    std::printf("  \"decode_errors\": %llu,\n",
                static_cast<unsigned long long>(stats.decode_errors));
    std::printf("  \"segment_errors\": %llu,\n",
                static_cast<unsigned long long>(stats.segment_errors));
    std::printf("  \"crossed_books\": %llu,\n",
                static_cast<unsigned long long>(books.crossed_books_observed()));
    std::printf("  \"sequence_gaps\": %lld,\n",
                static_cast<long long>(seq.total_gaps()));
    std::printf("  \"messages_lost\": %lld,\n",
                static_cast<long long>(seq.total_messages_lost()));
    std::printf("  \"duplicate_segments\": %lld,\n",
                static_cast<long long>(seq.total_duplicates()));
    std::printf("  \"elapsed_ns\": %lld,\n",
                static_cast<long long>(stats.wall_nanos));
    std::printf("  \"messages_per_second\": %.1f,\n",
                stats.messages_per_second());
    std::printf("  \"nanos_per_message\": %.2f,\n",
                stats.messages ? static_cast<double>(stats.wall_nanos) /
                                     static_cast<double>(stats.messages)
                               : 0.0);
    std::printf("  \"clock_overhead_ns\": %lld,\n",
                static_cast<long long>(clock_probe.overhead_ns));
    std::printf("  \"clock_tick_ns\": %lld,\n",
                static_cast<long long>(clock_probe.tick_ns));
    std::printf("  \"latency_ns\": {\"p50\": %lld, \"p90\": %lld, "
                "\"p99\": %lld, \"p999\": %lld, \"max\": %lld},\n",
                static_cast<long long>(hist.percentile(0.50)),
                static_cast<long long>(hist.percentile(0.90)),
                static_cast<long long>(hist.percentile(0.99)),
                static_cast<long long>(hist.percentile(0.999)),
                static_cast<long long>(hist.max()));
    std::printf("  \"books\": {\n");
    std::vector<Symbol> syms = books.symbols();
    for (std::size_t i = 0; i < syms.size(); ++i) {
        const OrderBook* book = books.find(syms[i]);
        Level bid, ask;
        bool have_bid = book && book->best_bid(bid);
        bool have_ask = book && book->best_ask(ask);
        std::printf("    \"%s\": {", syms[i].str().c_str());
        std::printf("\"bid_px\": %lld, \"bid_sz\": %llu, ",
                    static_cast<long long>(have_bid ? bid.price : 0),
                    static_cast<unsigned long long>(have_bid ? bid.size : 0));
        std::printf("\"ask_px\": %lld, \"ask_sz\": %llu, ",
                    static_cast<long long>(have_ask ? ask.price : 0),
                    static_cast<unsigned long long>(have_ask ? ask.size : 0));
        std::printf("\"bid_levels\": %zu, \"ask_levels\": %zu}%s\n",
                    book ? book->bid_levels() : 0,
                    book ? book->ask_levels() : 0,
                    i + 1 == syms.size() ? "" : ",");
    }
    std::printf("  }\n}\n");
}

} // namespace

int main(int argc, char** argv) {
    Options opts;
    if (!parse_options(argc, argv, opts)) return 2;

    PcapError load_error = PcapError::Ok;
    std::uint64_t skipped_packets = 0;
    std::vector<std::vector<std::uint8_t>> segments =
        load_segments(opts.pcap_path, load_error, skipped_packets);
    if (load_error != PcapError::Ok) {
        std::fprintf(stderr, "iexfh: %s: %s\n", opts.pcap_path.c_str(),
                     pcap_error_text(load_error));
        return 1;
    }
    if (segments.empty()) {
        std::fprintf(stderr, "iexfh: %s contained no UDP payloads\n",
                     opts.pcap_path.c_str());
        return 1;
    }

    using clock = std::chrono::steady_clock;

    // Three passes over the same in-memory segments, because one pass cannot
    // answer all three questions honestly.
    //
    // Correctness first, exactly once. --repeat must not touch this: replaying
    // a session onto an already-built book resends stale price levels, which
    // shows up as thousands of invented crossed books and a duplicate count the
    // size of the capture. Those numbers describe the replay, not the feed.
    BookManager books;
    SequenceTracker sequence;
    RunStats stats;
    for (const std::vector<std::uint8_t>& raw : segments) {
        ByteView segment{raw.data(), raw.size()};
        ++stats.packets;
        stats.bytes += raw.size();

        IexTpHeader header;
        if (parse_iextp_header(segment, header) == SegmentError::Ok) {
            sequence.observe(header.first_sequence_number, header.message_count);
        }

        SegmentResult result = for_each_message(segment, [&](ByteView body) {
            DeepDecodeResult decoded = decode_deep_message(body);
            if (decoded.ok()) {
                books.on_message(decoded.message);
                if (decoded.message.type == DeepMessageType::PriceLevelUpdate) {
                    ++stats.book_updates;
                } else if (decoded.message.type == DeepMessageType::TradeReport) {
                    ++stats.trades;
                }
            } else {
                ++stats.decode_errors;
            }
            ++stats.messages;
        });
        ++stats.segments;
        if (!result.ok()) ++stats.segment_errors;
    }

    // Throughput second. No clock reads inside the loop, because two per message
    // would cost more than handling the message and the rate would be measuring
    // the clock. The book here is scratch; only the elapsed time is kept.
    std::int64_t total_nanos = 0;
    {
        BookManager scratch;
        const auto run_start = clock::now();
        for (int pass = 0; pass < opts.repeat; ++pass) {
            for (const std::vector<std::uint8_t>& raw : segments) {
                ByteView segment{raw.data(), raw.size()};
                for_each_message(segment, [&](ByteView body) {
                    DeepDecodeResult decoded = decode_deep_message(body);
                    if (decoded.ok()) scratch.on_message(decoded.message);
                });
            }
        }
        const auto run_end = clock::now();
        total_nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(
                          run_end - run_start).count();
    }
    // Per-pass, so the rates stay comparable to the single-pass message count.
    stats.wall_nanos = total_nanos / opts.repeat;

    // Latency distribution last, instrumented, one pass, scratch book again.
    const ClockProbe clock_probe = measure_clock(10000);
    LatencyHistogram latency;
    {
        BookManager scratch;
        for (const std::vector<std::uint8_t>& raw : segments) {
            ByteView segment{raw.data(), raw.size()};
            for_each_message(segment, [&](ByteView body) {
                const auto msg_start = clock::now();
                DeepDecodeResult decoded = decode_deep_message(body);
                if (decoded.ok()) scratch.on_message(decoded.message);
                const auto msg_end = clock::now();
                latency.record(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                   msg_end - msg_start).count());
            });
        }
    }

    // Optional fourth pass: the same work split across a reader thread and a
    // decoder thread, to see what the handoff costs and whether the answer
    // changes. It should not change.
    const bool any_pipeline = opts.threaded || opts.batch > 0 || opts.shards > 0;
    PipelineStats pipe;
    ShardedStats sharded;
    bool pipeline_matched = false;

    // One lambda so the throughput run and the single-pass equivalence run
    // cannot drift apart. --shards wins over --batch, which wins over the
    // one-per-handoff baseline.
    auto replay = [&](int passes, bool handoff, BookManager& into) {
        if (opts.shards > 0) {
            ShardedStats s = run_sharded_replay(segments, passes, opts.shards,
                                                opts.ring, handoff, into);
            if (handoff) sharded = s;
            return s.total;
        }
        if (opts.batch > 0) {
            return run_batched_replay(segments, passes, opts.ring, opts.batch,
                                      handoff, into);
        }
        return run_threaded_replay(segments, passes, opts.ring, handoff, into);
    };

    if (any_pipeline) {
        // Throughput with the handoff timestamps OFF. Stamping every batch
        // costs enough to swallow the speedup: measuring it that way reported
        // 1.2x where the uninstrumented run gives well over 2x. Same trap as
        // the per-message latency above, one layer up.
        BookManager scratch;
        pipe = replay(opts.repeat, /*handoff=*/false, scratch);

        // Handoff distribution in its own single pass, instrumented.
        {
            BookManager timed;
            PipelineStats stamped = replay(1, /*handoff=*/true, timed);
            pipe.handoff.merge(stamped.handoff);
        }

        // The equivalence check has to replay the capture exactly once, because
        // `books` above was built in one pass. Comparing a repeated threaded
        // book against a single-pass reference would fail for the same reason
        // --repeat corrupts the correctness counters.
        if (opts.repeat == 1) {
            pipeline_matched = books_match(books, scratch);
        } else {
            BookManager once;
            replay(1, /*handoff=*/false, once);
            pipeline_matched = books_match(books, once);
        }
    }

    if (opts.json) {
        print_json(opts, stats, latency, books, sequence, clock_probe);
    } else {
        print_report(opts, stats, latency, books, sequence, skipped_packets,
                     clock_probe, total_nanos);
    }
    if (any_pipeline && !opts.json) {
        print_pipeline(opts, pipe, pipeline_matched, stats.messages_per_second(),
                       opts.shards > 0 ? &sharded : nullptr);
    }
    // A threaded run that disagrees with the single-threaded one is a bug worth
    // a non-zero exit status, not a line of output somebody might miss.
    if (any_pipeline && !pipeline_matched) return 3;
    return 0;
}
