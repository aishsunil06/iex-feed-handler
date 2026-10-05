# Does threading pay off here

Short answer: sharding the book by symbol does, batching the segment handoff
does not. Numbers below, measured, including the ones that do not flatter the
code.

## Why the naive pipeline lost

`run_threaded_replay` hands one segment across the ring per queue operation.
The segments are already parsed into memory before timing starts, so the
producer does almost nothing: it copies a pointer and a length and pushes them.
There is no work to overlap. What is left is one atomic release store per
segment plus a `std::this_thread::yield()` every time the ring is full, and the
ring is full essentially always because the consumer is doing all the work.
Those yields are syscalls, and there were tens of thousands of them.

So the two fixes are: make each handoff carry more, and give the consumer side
more than one thread.

## The two fixes

**Batched handoff** (`run_batched_replay`). The queue carries a `SegmentRange`,
a first index and a count into the caller's segment vector, so the atomic store
and the full-ring check amortise over `segments_per_batch` segments. The spin
loops also wait with a bounded spin (400 retries, then one yield) instead of
yielding on every failed push. `run_threaded_replay` keeps its bare yield on
purpose, so the comparison isolates batching rather than mixing two changes.

**Sharding by symbol** (`run_sharded_replay`). One reader thread frames each
segment, reads the type byte and, for the types that have one, the 8 symbol
bytes at offset 10, and routes the message body to `SymbolHash % shard_count`.
Each shard thread does the full decode into its own `BookManager`, and the
books are merged with `BookManager::absorb` after the joins.

This is correct because messages for one symbol always hash to the same shard,
so per-symbol ordering survives, and because one symbol's price level book is
independent of every other symbol's, so cross-shard interleaving cannot change
any book. `absorb` refuses to merge if two shards ever hold the same symbol,
which turns a routing bug into a visible failure instead of a plausible wrong
book.

## Measured

Capture: `tools/make_pcap.py --symbols <64 tickers> --messages 200000 --seed 3
--msgs-per-segment 8`, giving 25,000 segments and 200,000 messages. The pcap is
parsed into memory once, then the same in-memory segments are replayed 8 times
per configuration. 16-core machine, MinGW g++ 16.2.0, `-O2`.

A note on method, because the first attempt at this table was wrong twice.

**Absolute rates are not comparable across process invocations on this machine.**
Measuring single-threaded alone, nine times, gave a median of 16.3M msg/s in one
batch and 9.8M in another a minute later. Any speedup computed by dividing one
batch's median by another's inherits that 40% swing. So every ratio below comes
from a single `iexfh` invocation, which runs the single-threaded pass and the
pipeline pass back to back in the same process, and the table reports the median
ratio over 11 such invocations.

**Timestamping the handoff swallows the speedup.** Stamping every batch so the
handoff histogram can be populated reported 1.2x at four shards where the
uninstrumented run gives 2.2x. Throughput is now measured with handoff
measurement off and the distribution collected in a separate pass. This is the
same trap as the per-message latency figure, one layer up.

| Config | median speedup over single threaded |
|--------|------------------------------------:|
| `run_threaded_replay`, one segment per handoff | 0.81x |
| `run_batched_replay`, batch 64 | 0.81x |
| `run_batched_replay`, batch 256 | 1.00x |
| `run_sharded_replay`, 2 shards | 1.44x |
| `run_sharded_replay`, 4 shards | **2.20x** |
| `run_sharded_replay`, 6 shards | 2.00x |
| `run_sharded_replay`, 8 shards | 1.93x |
| `run_sharded_replay`, 16 shards | 1.57x |

Reproduce with:

```sh
for cfg in "--threaded" "--batch 256" "--shards 4"; do
    ./iexfh --pcap wide.pcap --repeat 8 $cfg --quiet | grep single-threaded
done
```

## What beats single threaded and what does not

Beats it: sharding at 2, 4, 6, 8 and 16 shards. Best is 4 shards at 2.20x.

Loses or ties: `run_threaded_replay` at 0.81x, and batching at 0.81x for batch
64. Batch 256 lands at exactly 1.00x, which is parity and not a win.

Batching did what it was supposed to do and it was not enough. At batch 256 the
producer stall count drops to zero, meaning the ring is never full any more, so
the handoff has stopped costing anything measurable. The run is still only at
parity with one thread, because the consumer is doing 100% of the decode work
and a producer that only copies pointers has nothing to contribute. Removing
the handoff cost cannot speed up work that was never split. That is the honest
result: fixing the queue fixed the queue, and the queue was not the ceiling.

Sharding is what actually splits the decode. The 2.20x at four shards is well
short of 4x, for three visible reasons. The reader thread still frames every
segment and hashes every symbol by itself, so it becomes the bottleneck as
shards are added, which is exactly what the stall counts show: at four shards
the reader stalls about 190,000 to 2,000,000 times on full rings, and at eight
and sixteen it stalls zero times while the shards stall tens of millions of
times waiting for work. Second, `MessageBatch` is about 528 bytes and is copied
by value into and out of the ring, so every message pays a memcpy the single
threaded path does not. Third, imbalance grows with shard count, reaching 1.994
at sixteen shards, so the slowest shard is doing twice the mean and caps the
speedup near 8x even with perfect everything else.

Past four shards the throughput goes down, not up. The reader cannot feed more
consumers, so extra shard threads add spinning and cache traffic without adding
work. The right shard count here is 4, and it will stay 4 until the reader side
is itself parallel or cheaper. Moving the pcap parsing onto the reader thread,
which is deliberately out of scope here, is the change that would give the
reader real work and shift this balance.

## Correctness

The equivalence tests in `tests/test_pipeline.cpp` are the point of the
exercise, not the throughput. Both new pipelines are asserted to produce books
identical to a single threaded decode (symbol set, per-symbol best bid and ask
price and size, level counts, `updates_applied`, `trades_seen`), across batch
sizes 1, 2, 7, 32 and 1000, shard counts 1, 2, 3, 4, 8 and 16, ring capacities
down to 2, with repeats, with malformed segments mixed in, and over repeated
runs so a bad interleaving has many chances to show up. No test asserts
anything about timing, sleeps, or which thread won a race.
