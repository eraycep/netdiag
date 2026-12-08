# Reproducible TCP connect latency experiment

This experiment validates workload connect timing alongside eBPF histograms
recorded by `netdiag record`, their analysis and baseline comparison. It uses a
temporary network namespace and veth pair. The
HTTP workload server runs in the temporary namespace, and the workload client
runs in the host namespace with one TCP connection per request.

The impaired run applies `tc netem delay` to the host side of the veth pair.
Because each request creates a new TCP connection, the TCP handshake crosses the
delayed path and the workload client's connect latency percentiles should
increase.

The default impairment is 150 ms, clearly above the analyzer's 100 ms threshold.
Each recorder starts one second before the client and is stopped after the
client finishes and a final sampling window passes. Its fallback duration is
`CLIENT_DURATION + 15` seconds; `INTERVAL` defaults to `500ms`.

## Requirements

- Linux with network namespace and `sch_netem` support
- Root privileges
- BPF/kprobe/tracepoint access for the connect collector
- `ip` and `tc` from iproute2
- Python 3
- Built `bin/netdiag` and `bin/netdiag-workload`

Run the default experiment with:

```sh
make experiment-connect-latency
```

The output defaults to:

- `connect-latency-baseline.txt`
- `connect-latency-impaired.txt`
- `connect-latency-baseline.json` and `connect-latency-impaired.json`
- `connect-latency-baseline-analysis.txt` and `connect-latency-impaired-analysis.txt`
- `connect-latency-compare.txt`

Parameters can be overridden:

```sh
sudo env \
  NETDIAG_BIN="$PWD/bin/netdiag" \
  WORKLOAD_BIN="$PWD/bin/netdiag-workload" \
  NETEM_DELAY=150ms \
  CLIENT_DURATION=15 \
  CONCURRENCY=8 \
  bash experiments/connect-latency.sh "$PWD"
```

Set `STRICT=1` to fail if workload connect p99 does not increase, the client
fails, histogram data is unavailable/invalid, either capture has fewer than 10
completed connects, the baseline already crosses the slow-connect threshold,
or the impaired slow-connect proportion fails to increase and reach 10%.
By default histogram/workload validation problems produce warnings so captures
remain available for inspection.

## Expected evidence

The baseline output should include low connect latency:

```text
Connect latency milliseconds: p50=... p95=... p99=... samples=...
```

The impaired output should show a higher connect p99. The script prints:

```text
baseline connect p99: ... ms
impaired connect p99: ... ms
```

The histogram checker also prints the number of completed connects and the
fraction taking at least 100 ms for each capture, using bucket deltas. The
baseline should have less than 10% slow connects and the impaired capture at
least 10%, producing an incident-only elevated-connect-latency finding. Compare
should show the increased slow-connect percentage. Exact p99 comes only from
the workload output, not from the kernel histogram.

## Visibility limits

The workload measurement is client-side timing from Go's `net/http/httptrace`.
It measures elapsed time between `ConnectStart` and successful `ConnectDone`.
It does not attribute time to DNS, SYN send, SYN-ACK receive, qdisc delay,
driver handoff, peer accept backlog, or application scheduling.

The eBPF histogram measures kernel connect entry to established state for
completed IPv4/IPv6 outbound connects. It is host-wide even though the server
is in a temporary namespace, so unrelated host connections can affect the
distribution. Failed and incomplete connects are excluded. Missing/invalid
histograms or counter resets invalidate the interval. Capture files retain
their restricted permissions and are returned to the invoking sudo user.

The experiment disables HTTP keepalives with `--new-connection` so each request
creates a TCP connection. This intentionally lowers throughput compared with
the default keepalive workload and should not be used for recorder-overhead
claims unless connect latency is the explicit diagnostic target.

Exact latency values are non-deterministic. If the impaired p99 does not rise
on a busy host, increase `NETEM_DELAY`, increase `CLIENT_DURATION`, or lower
background host activity.
