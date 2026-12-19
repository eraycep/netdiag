"""Record successful and refused loopback connects, then validate their reports."""

import errno
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time


FINDING = "Tracked TCP connects closed before establishment"


def connect_counter_delta(capture, field):
    for feature in capture.get("ebpf_features", []):
        if feature["name"] == "tcp_connect_latency" and feature["status"] != "enabled":
            raise ValueError("connect collector unavailable: " + feature.get("reason", feature["status"]))
    counts = []
    for sample in capture.get("samples", []):
        stats = sample.get("ebpf") or {}
        if any(f["name"] == "tcp_connect_latency" for f in stats.get("feature_errors", [])):
            raise ValueError("connect sampling failed")
        count = (stats.get("tcp_connect") or {}).get(field)
        if type(count) is not int or not 0 <= count < 2**64:
            raise ValueError(f"{field} counter missing or invalid")
        if counts and count < counts[-1]:
            raise ValueError(f"{field} counter reset")
        counts.append(count)
    if len(counts) < 2:
        raise ValueError("need at least two counter samples")
    return counts[-1] - counts[0]


def closed_delta(capture):
    return connect_counter_delta(capture, "closed_before_established")


def validate(baseline, impaired, baseline_report, impaired_report, comparison, attempts):
    before, after = closed_delta(baseline), closed_delta(impaired)
    print(f"tracked closes before establishment: baseline={before}, impaired={after}")
    if before != 0:
        raise ValueError("baseline contains tracked closes; retry on a quieter host")
    if after < attempts:
        raise ValueError(f"expected at least {attempts} impaired tracked closes, got {after}")
    if FINDING in baseline_report or FINDING not in impaired_report:
        raise ValueError("expected the tracked-close finding only in impaired analysis")
    expected = f"TCP connects closed before establishment: {before} -> {after}"
    if expected not in comparison:
        raise ValueError("comparison is missing the expected tracked-close delta")


def run_capture(binary, output_dir, label, attempts, interval, failure_mode="refused"):
    capture = output_dir / f"tcp-connect-{failure_mode}-{label}.json"
    report = output_dir / f"tcp-connect-{failure_mode}-{label}.txt"
    # Binding without listen reserves the impaired port while refusing connects.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        if label == "baseline":
            server.listen(1)
            server.settimeout(2)
        address = server.getsockname()
        if label == "impaired" and failure_mode == "immediate":
            # Caller runs in a new namespace without routes to this test address.
            address = ("198.51.100.1", 18080)
        print(f"recording {label}: {capture}", flush=True)
        recorder = subprocess.Popen([
            binary, "record", "--duration", f"{attempts * 2 + 15}s",
            "--interval", interval, "--max-samples", "3600", "--ebpf=true",
            "--max-ebpf-flows", "0", "--max-tcp-socket-queues", "0",
            "--output", str(capture),
        ])
        try:
            time.sleep(1)
            if recorder.poll() is not None:
                raise RuntimeError("recorder exited before workload started")
            for _ in range(attempts):
                if label == "baseline":
                    with socket.create_connection(address, timeout=2):
                        peer, _ = server.accept()
                        peer.close()
                else:
                    try:
                        with socket.create_connection(address, timeout=2):
                            raise RuntimeError("connection to failing destination succeeded")
                    except OSError as error:
                        expected = errno.ENETUNREACH if failure_mode == "immediate" else errno.ECONNREFUSED
                        if error.errno != expected:
                            raise
                time.sleep(0.02)
            outcome = "successful" if label == "baseline" else ("unroutable" if failure_mode == "immediate" else "refused")
            print(f"{label}: {attempts} {outcome} connects", flush=True)
            time.sleep(1)
        finally:
            if recorder.poll() is None:
                recorder.send_signal(signal.SIGINT)
            try:
                recorder.wait(timeout=10)
            except subprocess.TimeoutExpired:
                recorder.kill()
                recorder.wait()
                raise RuntimeError("recorder did not stop within 10 seconds")
        if recorder.returncode != 0:
            raise RuntimeError(f"recorder exited with status {recorder.returncode}")
    analysis = subprocess.check_output([binary, "analyze", str(capture)], text=True, timeout=10)
    report.write_text(analysis, encoding="utf-8")
    print(analysis, end="")
    return capture, json.loads(capture.read_text(encoding="utf-8")), analysis


def main():
    binary, directory, raw_attempts, interval, strict = sys.argv[1:]
    attempts = int(raw_attempts)
    if attempts < 1:
        raise ValueError("ATTEMPTS must be positive")
    output_dir = Path(directory)
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        baseline_path, baseline, baseline_report = run_capture(binary, output_dir, "baseline", attempts, interval)
        impaired_path, impaired, impaired_report = run_capture(binary, output_dir, "impaired", attempts, interval)
        comparison = subprocess.check_output([binary, "compare", str(baseline_path), str(impaired_path)], text=True, timeout=10)
        comparison_path = output_dir / "tcp-connect-refused-compare.txt"
        comparison_path.write_text(comparison, encoding="utf-8")
        print(comparison, end="")
        try:
            validate(baseline, impaired, baseline_report, impaired_report, comparison, attempts)
        except ValueError as error:
            print(f"{'error' if strict == '1' else 'warning'}: {error}", file=sys.stderr)
            if strict == "1":
                return 1
        print(f"captures and reports: {output_dir}/tcp-connect-refused-*")
    finally:
        # Preserve capture permissions; return generated files to the sudo user.
        if os.environ.get("SUDO_UID") and os.environ.get("SUDO_GID"):
            for suffix in ("baseline.json", "impaired.json", "baseline.txt", "impaired.txt", "compare.txt"):
                path = output_dir / f"tcp-connect-refused-{suffix}"
                if path.exists():
                    os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
