"""Validate recorded negative TCP connect returns from an unroutable namespace."""

import os
from pathlib import Path
import subprocess
import sys

from tcp_connect_refused import connect_counter_delta, run_capture


FINDING = "TCP connect functions returned immediate errors"


def validate(baseline, impaired, baseline_report, impaired_report, comparison, attempts):
    before = connect_counter_delta(baseline, "immediate_errors")
    after = connect_counter_delta(impaired, "immediate_errors")
    print(f"negative connect function returns: baseline={before}, impaired={after}")
    if before != 0:
        raise ValueError("baseline contains immediate errors; retry on a quieter host")
    if after < attempts:
        raise ValueError(f"expected at least {attempts} negative returns, got {after}")
    if FINDING in baseline_report or FINDING not in impaired_report or FINDING not in comparison:
        raise ValueError("expected the immediate-error finding only in impaired analysis and in comparison")
    expected = f"TCP connect immediate errors: {before} negative function returns -> {after} negative function returns"
    if expected not in comparison:
        raise ValueError("comparison is missing the expected immediate-error delta")


def main():
    binary, directory, raw_attempts, interval, strict = sys.argv[1:]
    attempts = int(raw_attempts)
    if attempts < 1:
        raise ValueError("ATTEMPTS must be positive")
    output_dir = Path(directory)
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        base_path, baseline, base_report = run_capture(binary, output_dir, "baseline", attempts, interval, "immediate")
        incident_path, incident, incident_report = run_capture(binary, output_dir, "impaired", attempts, interval, "immediate")
        comparison = subprocess.check_output([binary, "compare", str(base_path), str(incident_path)], text=True, timeout=10)
        (output_dir / "tcp-connect-immediate-compare.txt").write_text(comparison, encoding="utf-8")
        print(comparison, end="")
        try:
            validate(baseline, incident, base_report, incident_report, comparison, attempts)
        except ValueError as error:
            print(f"{'error' if strict == '1' else 'warning'}: {error}", file=sys.stderr)
            if strict == "1":
                return 1
        print(f"captures and reports: {output_dir}/tcp-connect-immediate-*")
    finally:
        if os.environ.get("SUDO_UID") and os.environ.get("SUDO_GID"):
            for suffix in ("baseline.json", "impaired.json", "baseline.txt", "impaired.txt", "compare.txt"):
                path = output_dir / f"tcp-connect-immediate-{suffix}"
                if path.exists():
                    os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
