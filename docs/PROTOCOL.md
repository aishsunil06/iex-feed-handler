# Wire formats this handler decodes

Written down here because the decoders, the synthetic capture generator, and the
tests all have to agree on byte offsets, and a disagreement shows up as a
confusing test failure rather than an obvious one.

Everything multi-byte is **little-endian**. Prices are signed 64-bit integers in
units of 1/10000 of a dollar, so `1234567` is $123.4567. Timestamps are signed
64-bit nanoseconds since the UNIX epoch. Symbols are exactly 8 bytes of ASCII,
padded on the right with spaces.

## Transport: IEX-TP

One UDP payload is one segment. A segment is a 40-byte header followed by a
block of messages.

| Offset | Size | Field |
|--------|------|-------|
| 0  | 1 | Version (1) |
| 1  | 1 | Reserved |
| 2  | 2 | Message protocol ID (`0x8004` is DEEP 1.0) |
| 4  | 4 | Channel ID |
| 8  | 4 | Session ID |
| 12 | 2 | Payload length, in bytes, of the message block |
| 14 | 2 | Message count |
| 16 | 8 | Stream offset, signed |
| 24 | 8 | First message sequence number, signed |
| 32 | 8 | Send time |

Each message in the block is a 2-byte length followed by that many body bytes.
A heartbeat is a segment with message count 0 and payload length 0.

Two decisions the spec leaves to the implementer, both made in `src/iextp.cpp`:

- **Trailing bytes after the last message are not an error.** Once the declared
  message count has been delivered, leftover payload is padding. Rejecting it
  would mean a feed that pads its datagrams looks corrupt.
- **A zero-length message block is delivered to the sink anyway.** The transport
  layer's job is framing, so an empty frame is well formed here and gets
  rejected one layer up, by `decode_deep_message`, as `EmptyMessage`.

Sequence numbers are per channel. `SequenceTracker` adopts the first number it
sees as the baseline rather than assuming a run starts at 1, because a capture
usually begins mid-session.

## Application: DEEP

DEEP is the depth-of-book feed. Every price level change on either side, every
trade, and the session bookkeeping messages.

| Type | Message | Bytes |
|------|---------|-------|
| `S` | System Event | 10 |
| `D` | Security Directory | 31 |
| `H` | Trading Status | 22 |
| `O` | Operational Halt Status | 18 |
| `P` | Short Sale Price Test Status | 18 |
| `E` | Security Event | 18 |
| `8` | Price Level Update, buy side | 30 |
| `5` | Price Level Update, sell side | 30 |
| `T` | Trade Report | 38 |
| `X` | Official Price | 26 |
| `B` | Trade Break | 38 |
| `A` | Auction Information | 80 |

### Price Level Update, the message that drives the book

| Offset | Size | Field |
|--------|------|-------|
| 0  | 1 | Type, `8` for buy or `5` for sell |
| 1  | 1 | Event flags |
| 2  | 8 | Timestamp |
| 10 | 8 | Symbol |
| 18 | 4 | Size, in shares |
| 22 | 8 | Price |

**Size is absolute, not a delta.** The message says how many shares are now
resting at that price in total, so applying one replaces the level rather than
adding to it. A size of 0 removes the level. Getting this backwards produces a
book that looks plausible for a few hundred messages and then drifts, which is
why `test_book.cpp` pins it directly.

Bit 0 of the event flags is "event processing complete". When it is clear, more
updates for the same event are coming and the book is momentarily inconsistent.
The handler records the flag on the decoded message and leaves the policy to the
caller.

### Trade Report

Same first 22 bytes as a price level update (type, sale condition flags,
timestamp, symbol, size, price), then an 8-byte trade ID.

A trade does **not** modify the book here. DEEP sends the price level updates
that drain the resting liquidity as separate messages, so applying the trade too
would double count. `BookManager::on_message` counts trades and nothing else.

### Trading Status

Type, status byte, timestamp, symbol, then a 4-byte ASCII reason. Status `H`
means halted, and the handler empties that symbol's book, since quotes published
before a halt should not be treated as live.

## Unknown message types are not errors

`decode_deep_message` returns `Ok` with type `Unknown` for a type byte it does
not recognise, and tolerates a body longer than the declared length. IEX extends
the protocol by adding message types and by appending fields to existing ones. A
strict decoder would break on the next revision of a feed that is otherwise
perfectly readable.

## Capture format

IEX publishes historical DEEP data as classic libpcap files. `src/pcap.cpp`
handles all four magic numbers (microsecond and nanosecond resolution, each in
both byte orders), Ethernet and raw-IPv4 link types, VLAN tags, and IPv4 headers
with options. It skips anything that is not IPv4/UDP rather than treating it as
a failure, because real captures contain ARP and other noise.

`tools/make_pcap.py` writes synthetic captures in the same format, with optional
injected sequence gaps, duplicate segments, and a truncated final segment, so
the error paths can be exercised offline without downloading anything.
