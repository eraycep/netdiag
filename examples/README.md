# Offline examples

Each directory contains two captures from a controlled Linux networking
experiment. Run these commands from the repository root after `make build`.

## [Qdisc drops](../docs/experiments/qdisc-drop.md)

The impaired run limited the outgoing queue to one packet and added 100 ms
of delay. Compare the qdisc and interface drop counters. The TCP segment
counts differ substantially between runs, so compare retransmission ratios
alongside the raw counts.

```sh
./bin/netdiag analyze examples/qdisc/impaired.json
./bin/netdiag compare examples/qdisc/baseline.json examples/qdisc/impaired.json
```

## [TCP connect latency](../docs/experiments/connect-latency.md)

The workload opened a new TCP connection for each HTTP request. The impaired
run added delay to the handshake path. The final comparison row shows how
many completed connects took at least 100 ms. These host-wide histogram
counts cannot identify individual requests or give an exact p95.

```sh
./bin/netdiag analyze examples/connect/impaired.json
./bin/netdiag compare examples/connect/baseline.json examples/connect/impaired.json
```

## What the examples retain

Both pairs keep all sample points, TCP segment counters and eBPF retransmit
events. The qdisc pair also includes interface and queue counters. The connect
pair includes the seven latency buckets. The files retain their original
recording versions, 7 and 15 respectively.

Host and interface identifiers, qdisc handles and calendar dates are
placeholders. Time starts at the first sample and is rounded to milliseconds.
Cumulative counters start at zero. Backlog values retain their observed sizes.
The examples omit endpoint tuples, process information, CPU and IRQ data,
and other unrelated measurements. Collector metadata describes the retained
data. Expect `unavailable` for omitted measurements.

These are reduced examples. Review your own recordings for sensitive data
before sharing them.
