#!/usr/bin/env python3
"""Check the feed handler's output against the capture generator's manifest.

The unit tests prove each piece decodes what it is handed. This proves the whole
path agrees with an independent description of what was written to the wire: a
different language, a different code path, and a book that was built as the
packets were generated rather than by replaying them.

  python tools/verify_run.py --binary ./iexfh.exe \\
      --pcap data/synthetic.pcap --manifest data/synthetic.json

Exit status is 0 when every check passes, 1 otherwise. Standard library only.
"""

import argparse
import json
import subprocess
import sys


def run_handler(binary, pcap):
    result = subprocess.run(
        [binary, "--pcap", pcap, "--json"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print("handler exited %d" % result.returncode)
        print(result.stderr.strip())
        sys.exit(1)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        print("handler did not emit valid JSON: %s" % exc)
        print(result.stdout[:2000])
        sys.exit(1)


class Checker:
    def __init__(self):
        self.failures = []
        self.checks = 0

    def eq(self, label, got, want):
        self.checks += 1
        if got != want:
            self.failures.append("%s: got %r, want %r" % (label, got, want))

    def report(self):
        for line in self.failures:
            print("FAIL %s" % line)
        verdict = "ok" if not self.failures else "FAILED"
        print(
            "%s: %d checks, %d failures"
            % (verdict, self.checks, len(self.failures))
        )
        return 0 if not self.failures else 1


def duplicated_message_count(manifest):
    """Messages the duplicate segments put on the wire a second time.

    The manifest's `total_messages` counts what the generator produced, not what
    a reader sees. A duplicated segment is a real datagram carrying real
    messages, so the handler counts them again and is right to.
    """
    return sum(d["message_count"] for d in manifest.get("duplicates", []))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="./iexfh.exe")
    parser.add_argument("--pcap", required=True)
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args()

    with open(args.manifest) as handle:
        manifest = json.load(handle)
    got = run_handler(args.binary, args.pcap)

    check = Checker()

    # Transport level.
    check.eq("packets", got["packets"], manifest["total_packets"])
    check.eq("segments", got["segments"], manifest["total_packets"])

    duplicated = duplicated_message_count(manifest)
    check.eq(
        "messages",
        got["messages"],
        manifest["total_messages"] + duplicated,
    )

    # The one segment error is the deliberately truncated final segment. Any
    # other count means the transport layer is either too strict or too loose.
    expected_segment_errors = 1 if manifest.get("truncated_last_segment") else 0
    check.eq("segment_errors", got["segment_errors"], expected_segment_errors)

    # Nothing in a well formed capture should fail to decode. The truncated
    # final message never reaches the DEEP layer, because the transport stops at
    # it, so this stays 0 even with the injected truncation.
    check.eq("decode_errors", got["decode_errors"], 0)

    # Gap and duplicate detection.
    check.eq("sequence_gaps", got["sequence_gaps"], manifest["gap_count"])
    check.eq(
        "messages_lost", got["messages_lost"], manifest["total_messages_lost"]
    )
    check.eq(
        "duplicate_segments",
        got["duplicate_segments"],
        manifest["duplicate_count"],
    )

    # The generator never writes a crossed book, so the handler must never
    # report one. A non-zero count here means the book is misapplying updates.
    check.eq("crossed_books", got["crossed_books"], 0)

    # Message mix. Price level updates and trades are counted separately by the
    # handler; both should match the manifest once duplicates are added back.
    by_type = manifest["messages_by_type"]
    dup_breakdown = manifest.get("duplicate_messages_by_type")
    if dup_breakdown:
        check.eq(
            "book_updates",
            got["book_updates"],
            by_type.get("price_level_update", 0)
            + dup_breakdown.get("price_level_update", 0),
        )
        check.eq(
            "trades",
            got["trades"],
            by_type.get("trade_report", 0) + dup_breakdown.get("trade_report", 0),
        )
    else:
        # Without a per-type duplicate breakdown the most we can assert is that
        # the handler saw at least the originals and no more than the originals
        # plus every duplicated message.
        for label, key in (
            ("book_updates", "price_level_update"),
            ("trades", "trade_report"),
        ):
            low = by_type.get(key, 0)
            high = low + duplicated
            check.checks += 1
            if not low <= got[label] <= high:
                check.failures.append(
                    "%s: got %d, want between %d and %d"
                    % (label, got[label], low, high)
                )

    # Final book state per symbol. This is the strongest check in the file: the
    # generator tracked the book while writing the packets, the handler rebuilt
    # it from the bytes, and the two have to agree exactly.
    check.eq("symbol count", len(got["books"]), len(manifest["books"]))
    for symbol, want in sorted(manifest["books"].items()):
        if symbol not in got["books"]:
            check.checks += 1
            check.failures.append("book %s: missing from handler output" % symbol)
            continue
        mine = got["books"][symbol]
        check.eq("%s best bid price" % symbol, mine["bid_px"],
                 want["best_bid_price"] or 0)
        check.eq("%s best bid size" % symbol, mine["bid_sz"],
                 want["best_bid_size"] or 0)
        check.eq("%s best ask price" % symbol, mine["ask_px"],
                 want["best_ask_price"] or 0)
        check.eq("%s best ask size" % symbol, mine["ask_sz"],
                 want["best_ask_size"] or 0)
        check.eq("%s bid levels" % symbol, mine["bid_levels"],
                 want["bid_levels"])
        check.eq("%s ask levels" % symbol, mine["ask_levels"],
                 want["ask_levels"])

    return check.report()


if __name__ == "__main__":
    sys.exit(main())
