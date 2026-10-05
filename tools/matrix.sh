#!/bin/sh
# End-to-end check across capture shapes. Each row generates a capture with a
# different mix of timestamp resolution, link type, segment packing, gaps,
# duplicates, heartbeats and truncation, replays it through the handler, and
# compares the result against the generator's own manifest.
#
# The unit tests cover each component in isolation. This covers the seams
# between them, which is where the layouts and the off-by-ones actually hide.
#
# Usage: ./tools/matrix.sh [path-to-binary]

set -u

BINARY="${1:-./iexfh.exe}"
WORK="${TMPDIR:-/tmp}/iexfh-matrix"
mkdir -p "$WORK"
failures=0

run() {
    desc="$1"
    shift
    if ! python tools/make_pcap.py --out "$WORK/m.pcap" \
            --manifest "$WORK/m.json" "$@" >/dev/null; then
        echo "GEN FAIL  $desc"
        failures=$((failures + 1))
        return
    fi
    out=$(python tools/verify_run.py --binary "$BINARY" \
              --pcap "$WORK/m.pcap" --manifest "$WORK/m.json" 2>&1 | tail -1)
    case "$out" in
        ok*) echo "PASS  $desc  ($out)" ;;
        *)   echo "FAIL  $desc  ($out)"; failures=$((failures + 1)) ;;
    esac
}

run "nanosecond timestamps"     --messages 2000 --seed 2 --nanos
run "raw IPv4 link type"        --messages 2000 --seed 3 --link-type 101
run "heartbeats every 10"       --messages 2000 --seed 4 --heartbeat-every 10
run "no gaps, no duplicates"    --messages 2000 --seed 5
run "1 message per segment"     --messages 2000 --seed 6 --msgs-per-segment 1
run "20 messages per segment"   --messages 2000 --seed 7 --msgs-per-segment 20
run "truncated final segment"   --messages 2000 --seed 8 --truncate-last
run "dense gaps and duplicates" --messages 5000 --seed 9 --gap-every 7 --dup-every 11
run "single symbol"             --messages 2000 --seed 10 --symbols AAPL
run "everything at once"        --messages 5000 --seed 11 --nanos --link-type 101 \
    --gap-every 13 --dup-every 17 --heartbeat-every 23 --truncate-last \
    --symbols A,BRK.B,GOOGL,SPY

echo "---"
if [ "$failures" -eq 0 ]; then
    echo "matrix clean"
    exit 0
fi
echo "$failures matrix failures"
exit 1
