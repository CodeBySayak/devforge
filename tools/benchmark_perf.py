#!/usr/bin/env python3
"""tools/benchmark_perf.py — Latency, Throughput & Memory Benchmark for Key Identity Guard.

Measures:
 1. Standard read latency (p50, p95, p99, mean)
 2. ML-KEM-768 protected_read round trip latency
 3. Key rotation latency
 4. Multi-node replication propagation latency
 5. External-key backup creation & restore latency
 6. Memory footprint (Resident Set Size via resource module)
"""

import base64
import os
import resource
import statistics
import sys
import tempfile
import time
from pathlib import Path

# Add project root to sys.path
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from track4 import backup, nodes, store
import team_app

try:
    from pqcrypto.kem import ml_kem_768
except ImportError:
    ml_kem_768 = None


def get_rss_mb() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF)
    # macOS ru_maxrss is in bytes, Linux is in kilobytes
    if sys.platform == "darwin":
        return usage.ru_maxrss / (1024 * 1024)
    return usage.ru_maxrss / 1024


def print_stats(name: str, times_ms: list[float]):
    p50 = statistics.median(times_ms)
    mean = statistics.mean(times_ms)
    p95 = statistics.quantiles(times_ms, n=20)[18] if len(times_ms) >= 20 else max(times_ms)
    p99 = statistics.quantiles(times_ms, n=100)[98] if len(times_ms) >= 100 else max(times_ms)
    print(f"  {name:<32}: mean={mean:6.3f} ms | p50={p50:6.3f} ms | p95={p95:6.3f} ms | p99={p99:6.3f} ms (N={len(times_ms)})")


def main():
    print("="*75)
    print("   KEY IDENTITY GUARD — PERFORMANCE & BENCHMARK REPORT")
    print(f"   Platform: {sys.platform} | Python: {sys.version.split()[0]}")
    print("="*75)

    with tempfile.TemporaryDirectory() as td:
        os.environ["TRACK4_STATE_DIR"] = td
        backup_key = b"benchmark-verification-key-32b!!"

        # Setup
        team_app.dispatch({
            "op": "setup",
            "key_material": "benchmark-master-secret-1234567890",
            "owners": {"asset-bench": "bench-user"},
            "contents": {"asset-bench": "BENCHMARK_PAYLOAD_DATA_STRING_123456"},
            "disabled": [],
        })

        # 1. Read Latency
        read_times = []
        for i in range(200):
            t0 = time.monotonic_ns()
            team_app.dispatch({
                "op": "read",
                "actor": "bench-user",
                "asset": "asset-bench",
                "request_id": f"bench-read-{i}",
            })
            read_times.append((time.monotonic_ns() - t0) / 1_000_000)

        # 2. Protected Read Latency
        prot_times = []
        if ml_kem_768:
            pk, _ = ml_kem_768.generate_keypair()
            pk_b64 = base64.b64encode(pk).decode("ascii")
            for i in range(100):
                t0 = time.monotonic_ns()
                team_app.dispatch({
                    "op": "protected_read",
                    "actor": "bench-user",
                    "asset": "asset-bench",
                    "public_key": pk_b64,
                    "challenge": f"challenge-bench-{i}",
                })
                prot_times.append((time.monotonic_ns() - t0) / 1_000_000)

        # 3. Rotate Latency
        rotate_times = []
        for i in range(20):
            t0 = time.monotonic_ns()
            team_app.dispatch({"op": "rotate"})
            rotate_times.append((time.monotonic_ns() - t0) / 1_000_000)

        # 4. Multi-node Propagation Latency
        repl_times = []
        for i in range(30):
            t0 = time.monotonic_ns()
            team_app.dispatch({"op": "revoke", "actor": f"user-rev-{i}"})
            repl_times.append((time.monotonic_ns() - t0) / 1_000_000)

        # 5. Backup & Restore Latency
        st = store.get_state_or_empty()
        bk_path = str(Path(td) / "bench_backup.json")
        backup_times = []
        for i in range(20):
            t0 = time.monotonic_ns()
            backup.create_backup(st, bk_path, backup_key)
            backup_times.append((time.monotonic_ns() - t0) / 1_000_000)

        restore_times = []
        for i in range(20):
            t0 = time.monotonic_ns()
            backup.restore_backup(bk_path, backup_key, current_state=st)
            restore_times.append((time.monotonic_ns() - t0) / 1_000_000)

        rss_mb = get_rss_mb()

        print("\n[+] Latency & Throughput Benchmark Results:")
        print_stats("read (standard)", read_times)
        if prot_times:
            print_stats("protected_read (ML-KEM-768)", prot_times)
        print_stats("key rotation (rotate)", rotate_times)
        print_stats("multi-node revoke & replicate", repl_times)
        print_stats("backup creation", backup_times)
        print_stats("backup restore & verification", restore_times)

        print("\n[+] Resource & Footprint Utilization:")
        print(f"  Peak Resident Memory (RSS)       : {rss_mb:6.2f} MB")
        print(f"  State File Size on Disk          : {Path(td, 'state.json').stat().st_size if Path(td, 'state.json').exists() else 0} bytes")
        print("="*75)


if __name__ == "__main__":
    main()
