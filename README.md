# iexfh: an IEX market data feed handler

Decodes IEX's DEEP market data feed from a packet capture, rebuilds the
depth-of-book order book for every symbol, and reports throughput and latency.
C++17, no dependencies, no build system beyond a Makefile.

On this machine it handles about **16 to 17 million messages a second**, roughly
**60 nanoseconds per message**, on a 50,000 message capture across three
symbols. Run to run that moves by a few percent, so treat it as an order of
magnitude rather than a benchmark score.

## What it does

A market data feed arrives as UDP multicast. Each datagram is an IEX-TP segment
carrying several DEEP messages, and each DEEP message is either a change to a
price level, a trade, or session bookkeeping. The handler does four things:

1. **Reads the capture.** `src/pcap.cpp` parses libpcap files in all four magic
   variants, strips Ethernet, VLAN tags, IPv4 and UDP, and skips frames that are
   not IPv4/UDP instead of failing on them.
2. **Frames the transport.** `src/iextp.cpp` walks a segment's 40-byte header
   and the length-prefixed message block, and tracks sequence numbers per
   channel so gaps and duplicate segments get counted rather than silently
   corrupting the book.
3. **Decodes the messages.** `src/deep.cpp` turns message bodies into typed
   events. Twelve message types, read byte by byte so an unaligned packet buffer
   is safe.
4. **Builds the book.** `src/book.cpp` keeps a sorted price level map per side
   per symbol, applies absolute resting sizes, removes levels on a zero size,
   and counts crossed books instead of pretending they cannot happen.

`src/pipeline.cpp` adds three parallel versions of steps 2 through 4. Two of
them lose to a single thread and one gives 2.2x. See below.

`docs/PROTOCOL.md` has the byte layouts and the places where the spec leaves a
decision to the implementer.

## Build and run

Needs a C++17 compiler and GNU Make. Nothing else.

```sh
make                 # builds iexfh and iexfh_tests
make test            # runs the test suite
```

On Windows with a portable MinGW, `./build.sh` and `./build.sh test` do the same
thing and put the toolchain on PATH first.

Generate a capture and replay it:

```sh
python tools/make_pcap.py --out data/synthetic.pcap --symbols AAPL,MSFT,SPY \
    --messages 50000 --seed 7 --msgs-per-segment 3 \
    --gap-every 2500 --dup-every 4000 --truncate-last \
    --manifest data/synthetic.json

./iexfh --pcap data/synthetic.pcap --depth 3
```

```
capture        data/synthetic.pcap
packets        16671 (0 non-UDP skipped)
segments       16671
messages       50012
book updates   41155
trades         5885
symbols        3
decode errors  0
segment errors 1
crossed books  0
sequence gaps  6 (18 messages lost, 4 duplicates)

throughput, uninstrumented
  3.145 ms over 1 replay pass, 3.145 ms per pass
  15900045 msg/s, 732.5 MB/s, 62.9 ns/msg

per-message handling latency, nanoseconds
  clock: 0 ns median read overhead, 100 ns tick
  samples 50012  min 0  mean 66  max 58200
  p50 100  p90 103  p99 103  p99.9 207
  p50 sits inside one clock tick, so everything below p90
  here is quantisation rather than signal. The ns/msg
  figure above is the usable per-message number.

final book

  AAPL     5 bid levels, 1 ask levels, spread 0.0500
          bid px     bid sz         ask px     ask sz
        217.2300       5800       217.2800       4500
        217.2200       2400
        217.2100        400
```

`--repeat N` replays the in-memory capture N times for a steadier throughput
number. `--threaded`, `--batch N` and `--shards N` select a parallel design and
`--ring N` sizes the queues. `--json` emits a machine-readable summary.
`--symbols` filters the book that gets printed.

## Measuring it honestly

Four things here were easy to get wrong and are worth saying out loud, because
every one of them produces a more flattering number than the truth.

**The per-message latency is at the clock's resolution floor.** Handling one
DEEP message costs tens of nanoseconds. `steady_clock` on Windows ticks at
100 ns, and the median cost of a clock read is 0 because two back-to-back reads
usually land in the same tick. So a p50 of 100 ns is one tick, not a measurement.
The program probes the clock and says so rather than printing a percentile table
that looks more precise than it is. The number that does mean something is
nanoseconds per message over a long uninstrumented run.

**Instrumenting the loop changes the thing being measured.** Two clock reads per
message cost more than the message handling. So throughput is measured in a
separate pass with no clock reads inside the loop, and the latency distribution
is collected in its own pass afterwards.

**`--repeat` must not touch the correctness counters.** Replaying a session onto
an already-built book resends stale price levels. The first version of this
reported 35,872 crossed books and 316,753 duplicate segments at `--repeat 20`,
all of them artefacts of the replay rather than anything in the feed. Counters
and final book state now come from exactly one pass; only the timing loop
repeats.

**Benchmarking the parallel designs needed both of the above at once.** Stamping
every queue handoff so the latency histogram could be filled reported 1.2x at
four shards where the uninstrumented run gives 2.2x. And absolute rates are not
comparable across process invocations on this machine: single-threaded alone
measured 16.3M msg/s in one batch of nine runs and 9.8M in another a minute
later. So each speedup is measured inside one process, against that same
process's own single-threaded pass, and reported as a median over 11 runs.

The capture is read into memory before any timing starts, so none of these
numbers include disk I/O.

## Threading: two ways that lose and one that wins

Three parallel designs are implemented, because the first two losing is what
pointed at the third.

| Design | Flag | Median speedup |
|--------|------|---------------:|
| One segment per handoff, two threads | `--threaded` | 0.81x |
| Batched handoff, two threads | `--batch 256` | 1.00x |
| Book sharded by symbol | `--shards 4` | **2.20x** |

Measured over 11 runs on a 64-symbol, 200,000 message capture, 16 cores.
`docs/THREADING.md` has the full table, the method, and the stall counts.

**The two-thread pipeline loses, and the queue is not why.** One thread frames
segments and hands them off, another decodes and applies them to the book, over
a lock-free single-producer single-consumer ring. It runs at 0.81x. Batching the
handoff drives the producer's stall count to zero, so the ring is never full and
the handoff has stopped costing anything measurable, and the result is still only
parity. Fixing the queue fixed the queue, and the queue was not the ceiling.

The real problem is that the reader has nothing to do. Segments are already in
memory before timing starts, so the producer copies a pointer while the consumer
does 100% of the decode. Removing handoff cost cannot speed up work that was
never split.

**Sharding by symbol is what actually splits it.** Distinct symbols are
independent in a price level book, and every message for one symbol hashes to
the same shard, so per-symbol ordering survives and no book is touched by two
threads. The reader reads the 8-byte symbol at its fixed offset, which is nearly
free next to a full decode, and routes the message body to one of N decoder
threads. Four shards gives 2.20x.

Past four it gets worse, not better. The reader still frames every segment
alone, so it saturates: at eight and sixteen shards it stalls zero times while
the shard threads stall tens of millions of times waiting for work. The right
shard count here is 4, and it stays 4 until the reader side is itself parallel.

Every pipeline rebuilds the book on its own threads, compares it against the
single-threaded result, and exits non-zero if they differ. Threading is supposed
to buy throughput, not a different answer.

## Tests

```
375 passed, 0 failed, 0 assertions failed
```

Unit tests, in a 40-line test framework in `tests/framework.hpp` so the project
stays dependency free:

| File | Tests | Covers |
|------|-------|--------|
| `test_types.cpp` | 11 | symbol packing, padding, hashing, price scaling |
| `test_pcap.cpp` | 36 | all four magics, byte swapping, VLAN, IPv4 options, fragments, truncation, snaplen clamping |
| `test_iextp.cpp` | 42 | segment framing, every truncation shape, gap and duplicate tracking |
| `test_deep.cpp` | 40 | every message type field by field, short bodies, unknown types, negative prices |
| `test_book.cpp` | 85 | level replacement and removal, ordering, depth, spread, midpoint rounding, crossed books, halts |
| `test_stats.cpp` | 38 | histogram bucket invariants, percentile accuracy, merging |
| `test_pipeline.cpp` | 123 | ring wrap and full/empty paths, two-thread ordering, threaded book equals single-threaded book, queue drain on shutdown |

Beyond the unit tests, `tools/make_pcap.py` writes a manifest describing the
exact state the capture should produce: final best bid and ask per symbol, level
counts, trade counts, injected gaps, duplicate segments. `tools/verify_run.py`
replays the capture and asserts the handler's output matches it.

That check is worth more than it looks. The generator tracked the book while it
was writing the packets. The handler rebuilt the book by reading those packets
back. Different language, different code path, and the two have to agree
exactly.

`tools/matrix.sh` runs that end to end across ten capture shapes: both timestamp
resolutions, both link types, one message per segment up to twenty, dense gaps
and duplicates, heartbeats, a truncated final segment, and all of it at once.

```sh
make test && ./tools/matrix.sh
```

## Layout

```
include/iexfh/     types, pcap, iextp, deep, book, stats, pipeline headers
src/               one translation unit per header, plus main.cpp
tests/             the framework and one test file per component
tools/             make_pcap.py, verify_run.py, matrix.sh
docs/PROTOCOL.md   wire layouts and the decisions the spec leaves open
docs/THREADING.md  what each parallel design measured, and why two of them lose
```

## Limits

- Replay only. There is no live socket receiver, no multicast join, and no
  recovery request to IEX's retransmission service when a gap is detected. Gaps
  are counted, not filled.
- Shard counts above 4 make things worse here, because the reader thread
  saturates. Parallelising the reader is not implemented.
- Validated against synthetic captures, not against a real IEX historical file.
  The generator and the decoders were written from the same written spec by
  different agents working independently, which catches a layout disagreement
  but would not catch a shared misreading of the spec itself.
- `DeepMessage` is one flat struct, so the wider messages are lossy. Auction
  Information keeps paired shares and the reference price and drops the other
  eight numeric fields.
