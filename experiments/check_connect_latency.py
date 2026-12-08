"""Validate baseline/incident completed-connect histograms from the experiment."""

import json
import sys


def histogram_delta(recording):
    for feature in recording.get("ebpf_features", []):
        if feature["name"] == "tcp_connect_latency" and feature["status"] != "enabled":
            raise ValueError("tcp_connect_latency unavailable: " + feature.get("reason", feature["status"]))
    samples = recording.get("samples", [])
    if len(samples) < 2:
        raise ValueError("need at least two samples")
    histograms = []
    for sample in samples:
        stats = sample.get("ebpf") or {}
        if any(error["name"] == "tcp_connect_latency" for error in stats.get("feature_errors", [])):
            raise ValueError("connect sampling failed")
        buckets = (stats.get("tcp_connect") or {}).get("latency_buckets", [])
        if len(buckets) != 7 or any(type(v) is not int or v < 0 for v in buckets):
            raise ValueError("missing or invalid connect histogram")
        if histograms and any(new < old for new, old in zip(buckets, histograms[-1])):
            raise ValueError("connect histogram counter reset")
        histograms.append(buckets)
    growth = [new - old for new, old in zip(histograms[-1], histograms[0])]
    total = sum(growth)
    if total < 10:
        raise ValueError(f"only {total} completed connects; need at least 10")
    slow = sum(growth[5:])
    return total, slow, slow / total


def validate(baseline, impaired):
    before = histogram_delta(baseline)
    after = histogram_delta(impaired)
    for label, (total, slow, fraction) in (("baseline", before), ("impaired", after)):
        print(f"{label} kernel connects: {total} completed, {slow} >=100ms ({fraction:.1%})")
    if before[2] >= 0.1:
        raise ValueError("baseline already crosses the slow-connect threshold; use a quieter host")
    if after[2] < 0.1 or after[2] <= before[2]:
        raise ValueError("impaired slow-connect proportion did not cross the threshold and increase; check NETEM_DELAY and workload duration")


def main():
    strict = sys.argv[3] == "1"
    try:
        with open(sys.argv[1], encoding="utf-8") as source:
            baseline = json.load(source)
        with open(sys.argv[2], encoding="utf-8") as source:
            impaired = json.load(source)
        validate(baseline, impaired)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"{'error' if strict else 'warning'}: {error}", file=sys.stderr)
        return 1 if strict else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
