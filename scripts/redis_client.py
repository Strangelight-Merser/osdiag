#!/usr/bin/env python3
"""Measure RESP2 reply completion on one persistent, closed-loop pipeline."""
import bisect
import collections
import json
import math
import os
import signal
import socket
import time

# The request mix, value, key and maximum in-flight count stay fixed.
def command(*args):
    return b"*%d\r\n" % len(args) + b"".join(
        b"$%d\r\n%s\r\n" % (len(arg), arg) for arg in args
    )


def main():
    value = b"x" * 64
    requests = (command(b"PING") + command(b"SET", b"k", value)
                + command(b"GET", b"k")) * 1024
    replies = (b"+PONG\r\n", b"+OK\r\n", b"$64\r\n" + value + b"\r\n")
    expected = b"".join(replies) * 1024
    ends = []
    size = 0
    for reply in replies * 1024:
        size += len(reply)
        ends.append(size)

    measure_s = int(os.environ.get("OSDIAG_REDIS_SECONDS", "3"))
    if measure_s <= 0:
        raise ValueError("OSDIAG_REDIS_SECONDS must be positive")
    start = stop = None
    finished = False

    def measure(_signum, _frame):
        nonlocal start, stop
        start = time.monotonic_ns()
        stop = start + measure_s * 1_000_000_000

    def finish(_signum, _frame):
        nonlocal finished
        finished = True

    signal.signal(signal.SIGUSR1, measure)
    signal.signal(signal.SIGTERM, finish)
    histogram = collections.Counter()
    with socket.create_connection(("127.0.0.1", 16379), timeout=5) as sock:
        ready = False
        while not finished or (stop is not None and time.monotonic_ns() < stop):
            sent = time.monotonic_ns()
            sock.sendall(requests)
            offset = count = 0
            while offset < size:
                chunk = sock.recv(size - offset)
                now = time.monotonic_ns()
                if not chunk or chunk != expected[offset:offset + len(chunk)]:
                    raise RuntimeError("Redis closed the connection or returned an unexpected reply")
                offset += len(chunk)
                completed = bisect.bisect_right(ends, offset)
                if start is not None and start <= now < stop and completed > count:
                    histogram[(now - sent + 999) // 1000] += completed - count
                count = completed
            if not ready:
                print("ready", flush=True)
                ready = True

    total = sum(histogram.values())
    if not total:
        raise RuntimeError("empty measurement")
    def percentile(p):
        rank = math.ceil(total * p / 100)
        for latency, n in sorted(histogram.items()):
            rank -= n
            if rank <= 0:
                return latency

    print(json.dumps(dict(config=dict(host="127.0.0.1", port=16379, protocol="RESP2", connections=1,
                                      commands=["PING", "SET", "GET"], key="k", value_bytes=len(value),
                                      pipeline=len(ends), affinity=sorted(os.sched_getaffinity(0))),
                          start_monotonic_ns=start, end_monotonic_ns=stop,
                          histogram_us=sorted(histogram.items()), requests=total, req_s=round(total / measure_s, 1),
                          p50=percentile(50), p95=percentile(95), p99=percentile(99))))


if __name__ == "__main__":
    main()
