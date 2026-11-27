"""Linux-only driver for bench_overhead.sh. Dependencies are in Dockerfile.dev."""
import hashlib
import json
import math
import multiprocessing
import os
from pathlib import Path
import signal
import statistics
import subprocess
import sys
import tempfile
import time


def worker(pipe):
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    block = bytes(256 * 1024)
    expected = hashlib.sha256(block).digest()
    # Keep the same OS thread alive for every mode, including the final drain.
    while pipe.recv() == "warmup":
        for duration in (1, 11):
            if duration == 11:
                pipe.send("ready")
                pipe.recv()
            latencies = []
            start = time.monotonic_ns()
            while time.monotonic_ns() - start < duration * 10**9:
                begin = time.monotonic_ns()
                digest = hashlib.sha256(block).digest()
                if len(latencies) % 32 == 31:
                    time.sleep(.012)
                if digest != expected:
                    raise RuntimeError("checksum mismatch")
                latencies.append((time.monotonic_ns() - begin) / 1000)
            elapsed = (time.monotonic_ns() - start) / 1e9
        pipe.send("done")
        latencies.sort()
        n = len(latencies)
        pipe.send((elapsed, n, statistics.mean(latencies), latencies[math.ceil(.99*n)-1]))


def objects(kind):
    return json.loads(subprocess.check_output(["bpftool", "-j", kind, "show"]))


def inventory():
    result = {}
    for kind in ("prog", "link", "map"):
        rows = objects(kind)
        if any(r.get("name", "").startswith("osdiag_") for r in rows):
            raise RuntimeError(f"osdiag {kind} present outside measurement")
        result[kind] = {r["id"] for r in rows}
    return result


def check_cleanup(before):
    for _ in range(30):
        try:
            if inventory() == before:
                return
        except RuntimeError:
            pass
        time.sleep(.1)
    after = inventory()
    changes = {k: {"added": sorted(after[k]-before[k]), "removed": sorted(before[k]-after[k])}
               for k in before if before[k] != after[k]}
    raise RuntimeError(f"BPF program/link/map inventory did not return to baseline: {changes}")


def map_kib(pid):
    ids = set()
    for fd in Path(f"/proc/{pid}/fdinfo").iterdir():
        try:
            lines = fd.read_text().splitlines()
        except FileNotFoundError:
            continue
        ids.update(int(line.split()[1]) for line in lines if line.startswith("map_id:"))
    owned = [r for r in objects("map") if r["id"] in ids]
    if not ids or len(owned) != len(ids):
        raise RuntimeError("incomplete observer map inventory")
    return sum(r["bytes_memlock"] for r in owned) / 1024


def ticks(pid):
    # Fields after the last ')' begin at field 3 (state).
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def receive(pipe, expected, timeout):
    if not pipe.poll(timeout):
        raise RuntimeError(f"timed out waiting for {expected}")
    value = pipe.recv()
    if expected and value != expected:
        raise RuntimeError(f"unexpected worker response {value}")
    return value


def trial(binary, mode, directory, baseline, tid, parent):
    observer = None
    log = Path(directory) / "windows"
    try:
        parent.send("warmup")
        receive(parent, "ready", 5)
        cpu = rss = maps = 0
        if mode != "off":
            args = [binary, "observe"]
            if mode in ("targeted_no_stack", "triggered_stack"):
                args += ["--tid", str(tid), "--diagnose", "--format", "jsonl"]
            if mode == "targeted_no_stack":
                args.append("--no-stack")
            with log.open("w") as output:
                observer = subprocess.Popen(args, stdout=output)
            for _ in range(100):
                if observer.poll() is not None:
                    raise RuntimeError("observer exited during attachment")
                if log.stat().st_size:
                    break
                time.sleep(.05)
            else:
                raise RuntimeError("no live observer window")
            maps = map_kib(observer.pid)
            initial = ticks(observer.pid)
        start = time.monotonic()
        parent.send("run")
        receive(parent, "done", 20)
        seconds = time.monotonic() - start
        if observer:
            cpu = (ticks(observer.pid)-initial) * 1000 / os.sysconf("SC_CLK_TCK") / seconds
            status = Path(f"/proc/{observer.pid}/status").read_text().splitlines()
            rss = int(next(line.split()[1] for line in status if line.startswith("VmHWM:"))) / 1024
        elapsed, n, avg, p99 = receive(parent, None, 5)
        count = hits = lost = failed = rejected = reports = 0
        if observer:
            # One further tick drains the last measured interval.
            time.sleep(1.1)
            observer.terminate()
            if observer.wait(timeout=5):
                raise RuntimeError("observer shutdown failed")
            windows = [json.loads(line) for line in log.read_text().splitlines()]
            if mode in ("targeted_no_stack", "triggered_stack"):
                sleep_events = (e for w in windows for e in w.get("evidence", [])
                                if e.get("metric") in ("syscall:nanosleep", "syscall:clock_nanosleep"))
                if not any(e.get("object", {}).get("tid") == tid for e in sleep_events):
                    raise RuntimeError(f"no target sleep syscall observed in {mode}")
            samples = [(s, w.get("stack_frames", {})) for w in windows for s in w.get("stack_samples", [])]
            count = len(samples)
            if mode in ("targeted_no_stack", "triggered_stack"):
                reports = len(windows)
                rejected = sum(w["status"] == "insufficient_evidence" for w in windows)
                quality = [q for w in windows for q in w["data_quality"]]
                lost = sum(q.get("lost_events") or 0 for q in quality)
                failed = sum(q.get("stack_failure", 0) for q in quality)
                if lost:
                    raise RuntimeError(f"{lost} lost events in {mode}")
            controls = {(w["sampling"]["epoch"], w["sampling"]["start_us"], w["sampling"]["end_us"])
                        for w in windows if w.get("sampling")}
            if mode == "triggered_stack":
                if len(controls) != 1:
                    raise RuntimeError(f"unexpected sampling epochs: {controls}")
                epoch, start_us, end_us = controls.pop()
                if epoch != 1 or end_us - start_us != 5_000_000:
                    raise RuntimeError("invalid sampling control window")
                stamps = sorted(s["time_us"] for s, _ in samples)
                if (any(not start_us <= stamp < end_us for stamp in stamps)
                        or any(b - a < 100_000 for a, b in zip(stamps, stamps[1:]))):
                    raise RuntimeError("sample outside control window or 10 Hz budget")
                intervals = [e for w in windows for e in w["evidence"]
                             if e["metric"] in ("syscall:nanosleep", "syscall:clock_nanosleep")
                             and e["object"].get("tid") == tid]
                for sample, frames in samples:
                    if sample["reason"] != "syscall" or not any(
                            frames.get(str(sample[k])) for k in ("kernel_id", "user_id")):
                        continue
                    if any(e["window"]["start_us"] <= sample["time_us"] < e["window"]["end_us"]
                           and e["metric"] == "syscall:" + sample.get("syscall", "") for e in intervals):
                        hits += 1
                successes = sum(q.get("stack_success", 0) for q in quality)
                if hits == 0 or successes + failed != 2 * count:
                    raise RuntimeError(f"invalid stack coverage/accounting: {hits=} {count=} {successes=} {failed=}")
                print(f"sampling epoch={epoch} start_us={start_us} end_us={end_us}")
            elif samples or controls:
                raise RuntimeError(f"unexpected sampling in {mode}")
        return [cpu, rss, maps, n/elapsed, avg, p99], (elapsed, n, count, hits, lost, failed, rejected, reports)
    finally:
        if observer and observer.poll() is None:
            observer.kill()
            observer.wait()
        check_cleanup(baseline)


def main():
    baseline = inventory()
    modes = ["off", "steady", "targeted_no_stack", "triggered_stack"]
    results = {m: [] for m in modes}
    print("kernel:", os.uname().release, os.uname().machine,
          "worker CPU:", min(os.sched_getaffinity(0)), "CLK_TCK:", os.sysconf("SC_CLK_TCK"))
    print("round mode seconds requests stacks cause_hits lost helper_fail rejected reports cpu_ms/s rss_MiB map_KiB req/s mean_us p99_us")
    parent, child = multiprocessing.Pipe()
    load = multiprocessing.Process(target=worker, args=(child,))
    load.start()
    child.close()
    try:
        print("worker TID:", load.pid)
        with tempfile.TemporaryDirectory() as directory:
            for i in range(len(modes)):
                for mode in modes[i:] + modes[:i]:
                    values, detail = trial(sys.argv[1], mode, directory, baseline, load.pid, parent)
                    results[mode].append(values)
                    print(i+1, mode, "%.4f %d %d %d %d %d %d %d" % detail, *(f"{v:.4f}" for v in values))
    finally:
        if load.is_alive():
            parent.send("stop")
            load.join(timeout=1)
        if load.is_alive():
            load.terminate()
        load.join()
        parent.close()
    means = {m: list(map(statistics.mean, zip(*runs))) for m, runs in results.items()}
    print("| mode | observer CPU ms/s | VmHWM MiB | map KiB | req/s (Δ) | mean µs (Δ) | P99 µs (Δ) |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for mode, row in means.items():
        cells = [f"{v:.2f}" for v in row[:3]]
        for v, base in zip(row[3:], means["off"][3:]):
            cells.append(f"{v:.2f} ({(v/base-1)*100:+.2f}%)")
        print("|", " | ".join([mode, *cells]), "|")
    no_stack, stack = means["targeted_no_stack"], means["triggered_stack"]
    print("triggered_stack vs targeted_no_stack:",
          f"observer CPU {stack[0]-no_stack[0]:+.2f} ms/s,",
          f"RSS {stack[1]-no_stack[1]:+.2f} MiB, map {stack[2]-no_stack[2]:+.2f} KiB,",
          *(f"{name} {(s/n-1)*100:+.2f}%" for name, s, n in zip(
              ("throughput", "mean", "P99"), stack[3:], no_stack[3:])))
    print("PASS: BPF program/link/map IDs restored after every trial")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    main()
