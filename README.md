# netdiag

An experimental Linux flight recorder for investigating TCP latency regressions.
Record a short capture, analyze the evidence, and compare normal behavior with
an incident.

Findings include measured evidence, confidence and a next debugging step.
They describe observations and correlations, not proven root cause.

## Quick start

Requires Linux, Go (see [go.mod](go.mod)) and `make`. eBPF collection requires
root or suitable BPF/perf capabilities. Optional qdisc and TCP RTT collection use
`tc` and `ss` from iproute2.

```sh
make build

# Replace eth0 with your interface, or omit --interface.
sudo ./bin/netdiag record --duration 30s --interface eth0 --output capture.json

./bin/netdiag analyze capture.json
./bin/netdiag compare baseline.json incident.json
```

For an unprivileged capture:

```sh
./bin/netdiag record --ebpf=false --duration 30s --output capture.json
```

## What it observes

- TCP retransmissions, socket queue growth, and optional RTT/congestion details.
- Per-CPU network softirq activity, CPU utilization, and optional process
  scheduler wait time.
- Interface errors/drops, IRQ affinity, and qdisc counters.
- eBPF IPv4/IPv6 retransmit flows, completed-connect latency histograms,
  closes before establishment, and immediate connect-function errors.

Captures use versioned JSON, bounded samples and atomic writes with `0600`
permissions. Optional collectors report availability and failure reasons.

Useful recording options:

| Option | Purpose |
| --- | --- |
| `--interval 500ms` | Change sampling frequency (default: 1s) |
| `--pid 1234` | Include selected-process scheduler counters |
| `--tcp-info` | Collect TCP RTT and congestion details through `ss` |
| `--max-ebpf-flows 0` | Omit retransmit flow tuples |
| `--max-tcp-socket-queues 0` | Omit socket queue tuples |

See the [usage and recording reference](docs/reference.md) for budgets,
histogram boundaries, diagnostic rules and output examples.

## Development and validation

```sh
make test              # Unprivileged Go tests
make test-integration  # Root eBPF tests; requires unshare, ip and tc
make generate          # Regenerate BPF bindings/objects; requires Clang and BPF headers
```

Generated BPF files are committed, so Clang is not required for normal builds.
The integration tests cover IPv4/IPv6 retransmissions, completed connects,
refused connects and immediate errors.

Reproduce diagnostic signals with the [experiment guides](docs/experiments):

- [Packet loss](docs/experiments/tcp-loss.md)
- [CPU contention](docs/experiments/cpu-contention.md) and [process scheduling](docs/experiments/process-sched-delay.md)
- [Qdisc drops](docs/experiments/qdisc-drop.md)
- [Unread receive queues](docs/experiments/tcp-rx-queue.md)
- [TCP RTT delay](docs/experiments/tcp-rtt-delay.md)
- [Connect latency](docs/experiments/connect-latency.md), [refused connects](docs/experiments/tcp-connect-refused.md) and [immediate errors](docs/experiments/tcp-connect-immediate.md)

To replay saved experiments without root, set `NETDIAG_REPLAY_DIR` to the
absolute path of the capture directory. With all nine experiments saved in
the repository root, run

```sh
NETDIAG_REPLAY_DIR="$PWD" go test -count=1 -v ./internal/analysis -run TestExperimentReplay
```

For paired captures, the target finding must appear only after impairment.
Other findings are logged for review. The packet loss and receive queue
experiments have a single capture each, so replay checks detection only.
Use a subtest name such as `-run TestExperimentReplay/qdisc-drop` to replay
one experiment. The regular Go tests use synthetic data and need no captures.

Recorder overhead and workload-impact methods are documented in
[benchmarks](docs/benchmarks).

## Scope and limitations

Procfs TCP data is network-namespace scoped; eBPF observations are host-wide.
Endpoint metadata may include unrelated connections. Immediate-error and
closed-before-establishment counts can overlap and must not be summed as unique
failures. The tool does not yet attribute individual request latency to exact
kernel stages.

For direction and current coverage, see the [roadmap](ROADMAP.md),
[Phase 2 status](docs/phase2-status.md), and [discovery notes](docs/discovery/README.md).

## License

Copyright 2026 Eray Cepni.

Netdiag is licensed under the [Apache License 2.0](LICENSE) unless a file
specifies otherwise.

- The two eBPF programs in `bpf/*.bpf.c` and their compiled `.o` files in
  `internal/ebpfcollector/` are available under your choice of the
  [MIT License](LICENSES/MIT.txt) or [GPL-2.0-only](LICENSES/GPL-2.0-only.txt).
- [`bpf/tcp_connect.h`](bpf/tcp_connect.h) retains its existing
  `LGPL-2.1 OR BSD-2-Clause` license declaration.
