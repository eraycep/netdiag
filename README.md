# netdiag

An experimental Linux flight recorder for investigating TCP latency regressions.
Record a short capture, analyze the evidence, and compare normal behavior with
an incident.

Findings include measured evidence, confidence and a next debugging step.
They describe observations and correlations, not proven root cause.

## Try it without root

On Linux x86-64, download the archive and `SHA256SUMS` from
[GitHub Releases](https://github.com/eraycep/netdiag/releases) once a tagged
release is available. In the download directory, run `sha256sum -c SHA256SUMS`,
extract the archive with `tar -xzf <archive-name>`, and enter the extracted
directory. The archive includes both binaries and the example captures.

To build from source, run `make build` on Linux with the Go version in
[go.mod](go.mod). The
[sanitized examples](examples/) come from controlled experiments. You can
replay them offline without loading eBPF programs or changing network settings.

```sh
./bin/netdiag compare examples/qdisc/baseline.json examples/qdisc/impaired.json
./bin/netdiag analyze examples/connect/impaired.json
```

### Packet drops with clean interface counters

The interface reported zero drops in both runs. The Linux queuing discipline
(qdisc) recorded **882 drops** in the impaired run, and the TCP retransmission
ratio rose from **0.02% to 37.94%**. The screenshot filters the comparison to
those three counters.

![Terminal comparison showing TCP retransmissions, qdisc drops and interface drops](docs/images/qdisc-compare.png)

### Slow TCP connections

In the baseline, none of 30,735 completed connections took 100 ms or longer.
After adding delay with `tc netem`, **264 of 266** reached that threshold.
The eBPF counters include all connections observed on the host.

![Terminal analysis showing 99.2% of completed TCP connects took at least 100 ms and suggested checks](docs/images/connect-analyze.png)

## Record your own capture

eBPF collection requires root or suitable BPF/perf capabilities. Optional
qdisc and TCP RTT collection use `tc` and `ss` from iproute2.

```sh
# Replace eth0 with your interface, or omit --interface.
sudo ./bin/netdiag record --duration 30s --interface eth0 --output capture.json
sudo ./bin/netdiag analyze capture.json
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

## Publishing a release

CI runs on branch pushes and pull requests. To publish a stable release, push
the intended commit and then push a new version tag. For example, for the
first release at the current commit, run

```sh
git tag -a v0.1.0 -m "netdiag v0.1.0"
git push origin v0.1.0
```

The release workflow runs CI on the tagged commit, packages Linux amd64
binaries, tests the extracted archive against the bundled examples, and
uploads the archive and checksums to GitHub Releases. It uses the repository's
built-in Actions token. The embedded TCP connect probes target x86 registers.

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
