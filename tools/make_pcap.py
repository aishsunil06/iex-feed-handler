#!/usr/bin/env python3
"""Generate a synthetic libpcap file of IEX-TP segments carrying DEEP messages.

This is the offline oracle for the C++ feed handler: it writes the capture and,
with --manifest, a JSON file recording the exact end state a correct decoder
must arrive at. Prices are always integers in units of 1/10000 dollar so the
comparison against the C++ book is exact.

Standard library only. Deterministic for a given --seed.
"""

import argparse
import json
import os
import random
import struct

# IEX-TP
IEXTP_VERSION = 1
DEEP_1_0 = 0x8004
HEADER_SIZE = 40

# Network framing defaults.
DEFAULT_DST_IP = "233.215.21.4"
DEFAULT_DST_PORT = 10378
DEFAULT_SRC_IP = "10.0.0.1"
DEFAULT_SRC_PORT = 50123
SRC_MAC = b"\x02\x00\x00\x00\x00\x01"

# One penny in IEX price units.
TICK = 100
MAX_LEVELS = 10

# Nanoseconds since epoch for 2024-01-02 09:30:00 UTC, near enough.
BASE_TIME_NS = 1704187800 * 1000000000

# Type byte to manifest key, for counting what a duplicated segment re-sends.
DUP_TYPE_NAMES = {
    b"S": "system_event",
    b"D": "security_directory",
    b"H": "trading_status",
    b"8": "price_level_update",
    b"5": "price_level_update",
    b"T": "trade_report",
}


def symbol_bytes(name):
    raw = name.encode("ascii")[:8]
    return raw + b" " * (8 - len(raw))


def pack_price_level_update(side, event_flags, ts, sym, size, price):
    # type, event flags, timestamp i64, symbol 8, size u32, price i64 = 30 bytes
    type_byte = b"8" if side == "B" else b"5"
    return (type_byte + struct.pack("<B", event_flags) + struct.pack("<q", ts) +
            sym + struct.pack("<I", size) + struct.pack("<q", price))


def pack_trade_report(flags, ts, sym, size, price, trade_id):
    # 38 bytes: the price level layout plus an i64 trade id.
    return (b"T" + struct.pack("<B", flags) + struct.pack("<q", ts) + sym +
            struct.pack("<I", size) + struct.pack("<q", price) +
            struct.pack("<q", trade_id))


def pack_system_event(code, ts):
    return b"S" + code + struct.pack("<q", ts)


def pack_trading_status(status, ts, sym, reason):
    raw = reason.encode("ascii")[:4]
    return (b"H" + status + struct.pack("<q", ts) + sym +
            raw + b" " * (4 - len(raw)))


def pack_security_directory(flags, ts, sym, round_lot, poc_price, luld_tier):
    return (b"D" + struct.pack("<B", flags) + struct.pack("<q", ts) + sym +
            struct.pack("<I", round_lot) + struct.pack("<q", poc_price) +
            struct.pack("<B", luld_tier))


def pack_segment(session_id, channel_id, stream_offset, first_seq, send_time,
                 messages, claim_extra_message=False):
    """Build one IEX-TP segment: a 40-byte header then length-prefixed bodies.

    Every multi-byte header field is little-endian, which is what IEX-TP uses.
    """
    block = b"".join(struct.pack("<H", len(m)) + m for m in messages)
    count = len(messages)
    if claim_extra_message:
        # A 2-byte length prefix with no body behind it: the claimed message
        # length runs past the end of the payload and the count is one too high.
        block += struct.pack("<H", 30)
        count += 1
    header = (struct.pack("<B", IEXTP_VERSION) + b"\x00" +
              struct.pack("<H", DEEP_1_0) +
              struct.pack("<I", channel_id) +
              struct.pack("<I", session_id) +
              struct.pack("<H", len(block)) +
              struct.pack("<H", count) +
              struct.pack("<q", stream_offset) +
              struct.pack("<q", first_seq) +
              struct.pack("<q", send_time))
    assert len(header) == HEADER_SIZE
    return header + block


def ipv4_checksum(header):
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ip_to_bytes(text):
    return bytes(int(part) for part in text.split("."))


def multicast_mac(dst_ip):
    octets = ip_to_bytes(dst_ip)
    # RFC 1112: the low 23 bits of the group address go into 01:00:5e.
    return bytes([0x01, 0x00, 0x5E, octets[1] & 0x7F, octets[2], octets[3]])


def build_frame(payload, ip_id, link_type, dst_ip, dst_port):
    # UDP checksum 0 means "not computed", which is legal over IPv4.
    udp = (struct.pack(">H", DEFAULT_SRC_PORT) + struct.pack(">H", dst_port) +
           struct.pack(">H", 8 + len(payload)) + b"\x00\x00" + payload)

    total_len = 20 + len(udp)
    ip_head = (b"\x45\x00" + struct.pack(">H", total_len) +
               struct.pack(">H", ip_id & 0xFFFF) + b"\x00\x00" + b"\x40\x11")
    addrs = ip_to_bytes(DEFAULT_SRC_IP) + ip_to_bytes(dst_ip)
    checksum = ipv4_checksum(ip_head + b"\x00\x00" + addrs)
    ip = ip_head + struct.pack(">H", checksum) + addrs

    if link_type == 1:
        return multicast_mac(dst_ip) + SRC_MAC + b"\x08\x00" + ip + udp
    return ip + udp


class PcapWriter:
    def __init__(self, path, link_type, nanos):
        self.nanos = nanos
        self.link_type = link_type
        self.fh = open(path, "wb")
        magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
        self.fh.write(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535,
                                  link_type))
        self.packets = 0

    def write(self, frame, ts_ns):
        sec = ts_ns // 1000000000
        frac = ts_ns % 1000000000
        if not self.nanos:
            frac //= 1000
        self.fh.write(struct.pack("<IIII", sec, frac, len(frame), len(frame)))
        self.fh.write(frame)
        self.packets += 1

    def close(self):
        self.fh.close()


class Book:
    """A plausible resting book. DEEP price level updates carry the absolute
    size now resting at a price, not a delta, so the generator has to hold the
    real state to emit correct sizes. Kept uncrossed and positive throughout."""

    def __init__(self, rng, name):
        self.name = name
        self.sym = symbol_bytes(name)
        # Start somewhere between $5 and $500, on a penny.
        self.mid = rng.randrange(50000, 5000000, TICK)
        self.bids = {}
        self.asks = {}
        self.trades = 0
        self.traded_shares = 0
        for i in range(1, 6):
            self.bids[self.mid - i * TICK] = rng.randrange(1, 40) * 100
            self.asks[self.mid + i * TICK] = rng.randrange(1, 40) * 100

    def best_bid(self):
        return max(self.bids) if self.bids else None

    def best_ask(self):
        return min(self.asks) if self.asks else None

    def next_price_level(self, rng):
        """Pick and apply the next level change. Returns (side, price, size),
        where size 0 means the level is removed, or None if nothing is legal."""
        side = "B" if rng.random() < 0.5 else "S"
        levels = self.bids if side == "B" else self.asks
        action = rng.random()

        if levels and action < 0.55:
            price = rng.choice(sorted(levels))
            size = rng.randrange(1, 60) * 100
        elif action < 0.80 and len(levels) < MAX_LEVELS:
            price = self._new_price(rng, side, levels)
            if price is None:
                if not levels:
                    return None
                price = rng.choice(sorted(levels))
            size = rng.randrange(1, 60) * 100
        elif levels:
            price = rng.choice(sorted(levels))
            size = 0
        else:
            price = self._new_price(rng, side, levels)
            if price is None:
                return None
            size = rng.randrange(1, 60) * 100

        if size == 0:
            del levels[price]
        else:
            levels[price] = size
        return (side, price, size)

    def _new_price(self, rng, side, levels):
        # A new level is only ever placed on the correct side of the opposing
        # best, so the book never crosses.
        if side == "B":
            opposite = self.best_ask()
            cap = (opposite - TICK) if opposite is not None else (self.mid - TICK)
            candidates = [cap - k * TICK for k in range(6)]
        else:
            opposite = self.best_bid()
            floor = (opposite + TICK) if opposite is not None else (self.mid + TICK)
            candidates = [floor + k * TICK for k in range(6)]
        candidates = [p for p in candidates if p > 0 and p not in levels]
        if not candidates:
            return None
        return rng.choice(candidates)

    def trade_price(self, rng):
        bb, ba = self.best_bid(), self.best_ask()
        if bb is not None and ba is not None:
            return bb if rng.random() < 0.5 else ba
        if bb is not None:
            return bb
        if ba is not None:
            return ba
        return self.mid

    def state(self):
        bb, ba = self.best_bid(), self.best_ask()
        return {
            "best_bid_price": bb,
            "best_bid_size": self.bids[bb] if bb is not None else 0,
            "best_ask_price": ba,
            "best_ask_size": self.asks[ba] if ba is not None else 0,
            "bid_levels": len(self.bids),
            "ask_levels": len(self.asks),
            "trade_count": self.trades,
            "traded_shares": self.traded_shares,
        }


HALT_REASONS = ["T1", "IPO1", "MCB1", "NA"]


def generate(args):
    rng = random.Random(args.seed)
    names = [s.strip().upper() for s in args.symbols.split(",") if s.strip()]
    if not names:
        raise SystemExit("--symbols must name at least one symbol")
    if args.messages < 2:
        raise SystemExit("--messages must be at least 2 (open and close events)")

    books = {name: Book(rng, name) for name in names}
    counts = {
        "system_event": 0,
        "price_level_update": 0,
        "trade_report": 0,
        "trading_status": 0,
        "security_directory": 0,
    }

    ts = BASE_TIME_NS
    bodies = [pack_system_event(b"O", ts)]
    counts["system_event"] += 1

    trade_id = 1
    # The closing system event is appended after the loop.
    target = args.messages - 1
    while len(bodies) < target:
        ts += rng.randrange(1000, 60000)
        book = books[rng.choice(names)]
        roll = rng.random()
        if roll < 0.82:
            update = book.next_price_level(rng)
            if update is None:
                continue
            side, price, size = update
            # Event flags bit 0 set means the book is in a consistent state.
            bodies.append(pack_price_level_update(side, 1, ts, book.sym, size,
                                                  price))
            counts["price_level_update"] += 1
        elif roll < 0.94:
            size = rng.randrange(1, 12) * 100
            price = book.trade_price(rng)
            bodies.append(pack_trade_report(0, ts, book.sym, size, price,
                                            trade_id))
            book.trades += 1
            book.traded_shares += size
            trade_id += 1
            counts["trade_report"] += 1
        elif roll < 0.97:
            bodies.append(pack_trading_status(b"T", ts, book.sym,
                                              rng.choice(HALT_REASONS)))
            counts["trading_status"] += 1
        else:
            bodies.append(pack_security_directory(0x80, ts, book.sym, 100,
                                                  book.mid, 0))
            counts["security_directory"] += 1

    ts += rng.randrange(1000, 60000)
    bodies.append(pack_system_event(b"C", ts))
    counts["system_event"] += 1

    return books, bodies, counts, names


def write_capture(args, bodies):
    per = max(1, args.msgs_per_segment)
    segments = [bodies[i:i + per] for i in range(0, len(bodies), per)]

    writer = PcapWriter(args.out, args.link_type, args.nanos)
    gaps = []
    dups = []
    seq = 1
    stream_offset = 0
    ip_id = 1
    ts = BASE_TIME_NS
    heartbeats = 0
    dup_counts = {}

    for index, msgs in enumerate(segments, start=1):
        if args.gap_every and index % args.gap_every == 0:
            lost = per
            gaps.append({
                "segment_index": index,
                "expected_sequence": seq,
                "actual_sequence": seq + lost,
                "messages_lost": lost,
            })
            seq += lost
            # The segment that went missing would have carried bytes too.
            stream_offset += lost * 32

        ts += 250000
        truncate = bool(args.truncate_last and index == len(segments))
        payload = pack_segment(args.session_id, args.channel_id, stream_offset,
                               seq, ts, msgs, claim_extra_message=truncate)
        frame = build_frame(payload, ip_id, args.link_type, args.dst_ip,
                            args.dst_port)
        ip_id += 1
        writer.write(frame, ts)

        stream_offset += len(payload) - HEADER_SIZE
        sent_seq = seq
        seq += len(msgs)

        if args.dup_every and index % args.dup_every == 0:
            ts += 1000
            writer.write(frame, ts)
            dups.append({
                "segment_index": index,
                "duplicated_sequence": sent_seq,
                "message_count": len(msgs),
            })
            # A reader counts these messages a second time, so record what they
            # were. Without this the integration check can only assert a range.
            for body in msgs:
                name = DUP_TYPE_NAMES.get(body[0:1])
                if name:
                    dup_counts[name] = dup_counts.get(name, 0) + 1

        if args.heartbeat_every and index % args.heartbeat_every == 0:
            ts += 1000
            hb = pack_segment(args.session_id, args.channel_id, stream_offset,
                              seq, ts, [])
            writer.write(build_frame(hb, ip_id, args.link_type, args.dst_ip,
                                     args.dst_port), ts)
            ip_id += 1
            heartbeats += 1

    packets = writer.packets
    writer.close()
    return {
        "total_segments": len(segments),
        "total_packets": packets,
        "heartbeats": heartbeats,
        "gaps": gaps,
        "duplicates": dups,
        "duplicate_messages_by_type": dup_counts,
        "last_sequence": seq - 1,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True)
    ap.add_argument("--symbols", default="AAPL,MSFT,SPY")
    ap.add_argument("--messages", type=int, default=50000)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--msgs-per-segment", type=int, default=3)
    ap.add_argument("--nanos", action="store_true")
    ap.add_argument("--link-type", type=int, default=1, choices=[1, 101, 228])
    ap.add_argument("--gap-every", type=int, default=0)
    ap.add_argument("--dup-every", type=int, default=0)
    ap.add_argument("--heartbeat-every", type=int, default=0)
    ap.add_argument("--truncate-last", action="store_true")
    ap.add_argument("--manifest", default=None)
    ap.add_argument("--session-id", type=int, default=0x5EC51001)
    ap.add_argument("--channel-id", type=int, default=1)
    ap.add_argument("--dst-ip", default=DEFAULT_DST_IP)
    ap.add_argument("--dst-port", type=int, default=DEFAULT_DST_PORT)
    args = ap.parse_args()

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    books, bodies, counts, names = generate(args)
    wire = write_capture(args, bodies)

    for book in books.values():
        bb, ba = book.best_bid(), book.best_ask()
        if bb is not None and ba is not None:
            assert bb < ba, "generator produced a crossed book"
        assert all(p > 0 for p in book.bids), "non-positive bid price"
        assert all(p > 0 for p in book.asks), "non-positive ask price"

    manifest = {
        "seed": args.seed,
        "symbols": names,
        "link_type": args.link_type,
        "nanosecond_timestamps": bool(args.nanos),
        "msgs_per_segment": args.msgs_per_segment,
        "protocol_id": DEEP_1_0,
        "channel_id": args.channel_id,
        "session_id": args.session_id,
        "dst_ip": args.dst_ip,
        "dst_port": args.dst_port,
        "total_messages": len(bodies),
        "messages_by_type": counts,
        "total_segments": wire["total_segments"],
        "total_packets": wire["total_packets"],
        "heartbeats": wire["heartbeats"],
        "gap_count": len(wire["gaps"]),
        "total_messages_lost": sum(g["messages_lost"] for g in wire["gaps"]),
        "gaps": wire["gaps"],
        "duplicate_count": len(wire["duplicates"]),
        "duplicates": wire["duplicates"],
        "duplicate_messages_by_type": wire["duplicate_messages_by_type"],
        "truncated_last_segment": bool(args.truncate_last),
        "first_sequence_number": 1,
        "last_sequence_number": wire["last_sequence"],
        "price_units_per_dollar": 10000,
        "books": {name: books[name].state() for name in names},
    }

    if args.manifest:
        man_dir = os.path.dirname(os.path.abspath(args.manifest))
        if man_dir:
            os.makedirs(man_dir, exist_ok=True)
        with open(args.manifest, "w") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True)
            fh.write("\n")

    print("wrote %s: %d packets, %d segments, %d messages, %d bytes" % (
        args.out, wire["total_packets"], wire["total_segments"], len(bodies),
        os.path.getsize(args.out)))


if __name__ == "__main__":
    main()
