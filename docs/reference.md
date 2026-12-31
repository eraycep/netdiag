# Usage and recording reference

Run the commands below from the repository root. For the quick start, see the
[README](../README.md).

## Additional recording options

Measure workload-level TCP connect latency with the synthetic workload client:

```sh
./bin/netdiag-workload client \
  --url http://127.0.0.1:18080/payload \
  --duration 10s \
  --concurrency 8 \
  --new-connection
```

`--new-connection` disables keepalives so each request creates a TCP
connection. This measures client-side connect latency. With `--ebpf=true`,
`netdiag record` also records a separate kernel-observed connect histogram.

Connect data appears under `samples[].ebpf.tcp_connect.latency_buckets` as seven
disjoint cumulative counts: `<1ms`, `[1,5)ms`, `[5,10)ms`, `[10,50)ms`,
`[50,100)ms`, `[100,500)ms`, and `>=500ms`. Counts include completed outbound
TCP connections across the host, without interface or process filtering. The
`tcp_connect` field is absent when unavailable; seven zeros mean collection
worked but no completions were observed. The `tcp_connect_latency` feature and
`ebpf_tcp_connect` collector statuses record availability independently from
retransmission collection. Sampling errors appear in `ebpf.feature_errors`.
Analysis reports a possible elevated-connect-latency finding when at least 10
connects completed during the capture and at least 10% took 100 ms or longer.
These are initial diagnostic thresholds, not an application SLO. Analysis and
comparison use first-to-last bucket deltas, excluding pre-capture completions.
Comparison shows completed counts and the proportion taking at least 100 ms.
With zero completions the count is zero and the proportion is unavailable.
Missing/invalid samples and counter resets make the interval unavailable for
connect analysis. Histogram buckets do not provide exact percentiles, DNS time,
or HTTP request latency, and exclude failed/incomplete connections.

`samples[].ebpf.tcp_connect.closed_before_established` is a separate cumulative
count of tracked sockets that reached close before establishment. It does not
appear when not collected (including older captures); a value of `0` means
collection succeeded and observed zero tracked closes. It does not
classify refusal, timeout or cancellation, and may miss immediate errors without
a close transition, failed start-map insertions and LRU-evicted starts. The
analyzer reports "Tracked TCP connects closed before establishment" when the
counter increases, with a possible-confidence warning and guidance to check
refusal, handshake timeouts and cancellation. Comparison shows the first-to-last
count increase; missing samples or resets produce `unavailable`, not zero.
The finding describes observed outcomes, not a failure-rate threshold or cause.

`samples[].ebpf.tcp_connect.immediate_errors` records cumulative negative returns
from `tcp_v4_connect` and `tcp_v6_connect`. It is absent when not collected;
an explicit zero means collection succeeded. This counts function returns,
not unique failed connections: nested IPv4-mapped IPv6 calls can count twice,
and an attempt can also increment `closed_before_established`. Do not sum these
counters as a unique failure total. Positive counter growth produces the finding
"TCP connect functions returned immediate errors". Comparison shows negative
function-return deltas, with missing samples and resets marked unavailable.

Disable eBPF explicitly when running unprivileged:

```sh
./bin/netdiag record --ebpf=false --duration 30s --output capture.json
```

Record selected-process scheduler counters:

```sh
./bin/netdiag record --pid 1234 --duration 30s --output capture.json
```

Limit serialized TCP socket queue snapshots:

```sh
./bin/netdiag record --max-tcp-socket-queues=16 --duration 30s --output capture.json
```

Use `--max-tcp-socket-queues=0` to keep aggregate socket queue counters while
omitting per-socket queue tuples from each sample. Socket queue tuples include
local and remote IP addresses and ports.

Collect optional TCP RTT and congestion details from `ss -tin`:

```sh
./bin/netdiag record --tcp-info --max-tcp-info-sockets=32 --duration 30s --output capture.json
```

Use `--max-tcp-info-sockets=0` to keep the collector visibility entry while
omitting per-socket TCP info tuples. TCP info tuples include local and remote IP
addresses and ports.

Limit serialized eBPF per-flow retransmit entries:

```sh
./bin/netdiag record --max-ebpf-flows=64 --duration 30s --output capture.json
```

Use `--max-ebpf-flows=0` to keep the host-wide eBPF retransmission counter and
flow-count metadata while omitting per-flow entries from each sample.

Limit how many samples can serialize eBPF per-flow entries:

```sh
./bin/netdiag record --max-ebpf-flow-samples=10 --duration 30s --output capture.json
```

Use `--max-ebpf-flow-samples=-1` for the default unlimited sample budget.

## Recording behavior

Recordings stop when either `--duration` or `--max-samples` is reached. The
sample limit defaults to `3600` and must be positive. Reaching it before the
requested duration prints a notice.

If a required collector fails after sampling has started, for example because
the selected interface disappeared, the samples collected so far are saved and
the command exits with an error.

The completed recording is written to a temporary file with `0600` permissions
and atomically renamed over the output path. If the process is interrupted
during writing, an existing capture is not replaced by partial JSON.

The recording format is versioned JSON. Each sample includes:

- wall-clock UTC timestamp for correlation with external events;
- monotonic elapsed nanoseconds for duration and delta calculations;
- collected counter groups;
- optional collector outputs when available.

Version 3 and later recordings use monotonic elapsed time during analysis, so
wall-clock corrections cannot create invalid capture durations.

TCP socket queue tuples are bounded by `--max-tcp-socket-queues`. Aggregate TCP
socket queue counters are still collected when the tuple limit is zero. Samples
include `socket_queue_count` and `top_queues_truncated` when more non-empty
socket queues were observed than serialized. Socket queue tuples include local
and remote IP addresses and ports; set `--max-tcp-socket-queues=0` to omit them
while keeping aggregate socket queue counters.

eBPF per-flow retransmission entries are bounded twice: the kernel map uses an
LRU cap, and the recorder serializes at most `--max-ebpf-flows` entries per
sample. `--max-ebpf-flow-samples` can also limit how many samples serialize
flow details during a recording. Samples include `tcp_retransmit_flow_count`,
`tcp_retransmit_flows_truncated` and, when a recording-wide budget omits flow
details, `tcp_retransmit_flows_omitted_reason`.

TCP info collection is opt-in because it stores endpoint metadata from
established sockets. When enabled with `--tcp-info`, the recorder runs `ss -tin`
once per sample and stores a bounded list sorted by highest RTT first. Samples
include `count` and `truncated` when more established sockets were observed
than serialized.

## Current signals

| Signal | Source | Scope |
| --- | --- | --- |
| TCP segments, retransmits and input errors | `/proc/net/snmp` | network namespace |
| TCP socket queue aggregates | `/proc/net/tcp`, `/proc/net/tcp6` | network namespace |
| TCP RTT and congestion details | `ss -tin` | network namespace, opt-in, endpoint metadata, truncated by `--max-tcp-info-sockets` |
| `NET_RX` and `NET_TX` softirq counters | `/proc/softirqs` | per CPU and host totals |
| CPU scheduler counters | `/proc/stat` | per CPU |
| CPU pressure | `/proc/pressure/cpu` | host, optional |
| Selected process scheduler counters | `/proc/<pid>/schedstat` | selected process when `--pid` is set |
| Interface packets, bytes, drops and errors | `/sys/class/net/*/statistics` | selected interface |
| IRQ counts and affinity | `/proc/interrupts`, `/proc/irq/*/smp_affinity_list`, `/sys/class/net/*/device/msi_irqs` | selected interface when discoverable |
| NUMA placement | `/sys/class/net/*/device/numa_node`, `/sys/devices/system/node/node*/cpulist` | selected interface and host nodes, read once |
| NUMA page allocations | `/sys/devices/system/node/node*/numastat` | host-wide per node, multi-node hosts only |
| Qdisc counters | `tc -s qdisc show dev <iface>` | selected interface |
| TCP retransmit tracepoint count | eBPF `tcp_retransmit_skb` | host-wide |
| Completed TCP connect latency histogram | eBPF connect kprobes and `inet_sock_set_state` | host-wide, IPv4 and IPv6 |
| TCP retransmit per-flow counters | eBPF `tcp_retransmit_skb` | bounded IPv4 and IPv6 flow tuples, host-wide source, truncated by `--max-ebpf-flows` |
| Host metadata | hostname, kernel release | host |

The IRQ, NUMA, qdisc, TCP info and eBPF collectors are best-effort optional signals.
If one of them is unavailable, `netdiag` records the failure in the collector
manifest and continues capturing required counters. eBPF recordings also include an
`ebpf_features` section so individual eBPF signals can report `enabled`,
`disabled` or `unavailable` as the collector grows beyond the initial
all-or-nothing retransmit tracepoint object.

Required collectors:

- `proc_tcp`
- `proc_tcp_sockets`
- `proc_softirq`
- `proc_cpu`
- `interface_stats` when `--interface` is set

Optional collectors:

- `proc_pid_schedstat`
- `proc_interrupts`
- `numa_topology`
- `numa_memory`
- `tc_qdisc`
- `ss_tcp_info`
- `ebpf_tcp_retransmit`
- `ebpf_tcp_connect`

## Current findings

The analyzer currently reports conservative evidence-backed findings:

- elevated TCP retransmissions;
- TCP socket queue growth;
- elevated TCP RTT when `--tcp-info` is enabled;
- selected-process runqueue wait growth when `--pid` is set;
- selected-interface drops or errors;
- cumulative counter resets during the capture;
- network receive processing concentrated on a busy CPU;
- most interface interrupts handled on a remote NUMA node (informational).

The NUMA finding needs `--interface`, at least 1,000 interrupts during the
capture, and at least half of them on CPUs outside the interface's node. It uses
measured interrupt counts, not affinity masks. It is informational because
remote placement can be intentional. Comparison shows the remote share as
`remote NUMA interrupts` when either capture has it. The share is unavailable
when the interface's node is unknown or has no CPUs, when all CPUs share one
node, or when interrupt counters have gaps or resets.

On hosts with more than one node, that finding also shows how many page
allocations landed on a different node than the allocating CPU (`other_node`)
or missed their preferred node (`numa_miss`). Comparison shows the first as
`remote NUMA page allocations (host-wide)`. These counters cover the whole host,
not just network traffic, so they never produce a finding by themselves.

When eBPF per-flow retransmission data is available, TCP retransmission findings
include the top IPv4 and IPv6 flow tuples as supporting evidence. If the serialized flow
list was capped by `--max-ebpf-flows`, the finding also reports the truncation.
If an eBPF feature was disabled or unavailable, the finding reports that
visibility gap with the recorded reason when one is available.

When `--tcp-info` is enabled, TCP RTT findings report the highest observed RTT
from `ss -tin`, the socket endpoint tuple, and cwnd/retransmission metadata
when present. This is a conservative signal; it does not prove path congestion
by itself.

Each finding includes:

- severity;
- confidence;
- factual evidence;
- next verification step.

`netdiag compare` groups findings into incident-only, shared and baseline-only
sets, reports collector visibility differences, and prints key counter delta
changes such as TCP retransmits and qdisc drops.

A measured zero means the collector observed no increase. Missing counter
samples, disabled or unavailable collectors, counter resets, and changes to
the set of qdiscs make the affected interval deltas `unavailable`. Other
signals remain usable. With zero outbound TCP segments, comparison shows
the retransmit count and marks the percentage unavailable.

Qdisc totals follow the parent/child hierarchy. Parents such as `mq` and `htb`
already include their children's drops, so each subtree contributes the larger
of its own count and its children's combined count.

TCP receive and transmit queue sizes and non-empty socket counts come from
the respective peak samples. The top socket list comes from the sample with
the largest combined queue size. A missing socket snapshot makes these
comparisons unavailable, including for older recordings without socket data.

Captures recorded with `--pid` also include
selected-process scheduler deltas from the first to the last sample. Missing
scheduler samples, PID changes, or decreasing scheduler counters make these
deltas unavailable. Captures recorded with `--tcp-info` include
the highest observed TCP RTT when either side has a positive RTT measurement.
Sockets without a reported RTT do not contribute to that maximum. When
both captures include eBPF retransmit flow data, the comparison also shows the
top IPv4 and IPv6 flow tuples and whether a flow list was truncated by
`--max-ebpf-flows`. If an eBPF feature reports sample-level errors in either
capture, compare includes an `eBPF feature errors` row.

Example:

```text
Finding 1: TCP retransmissions were elevated during the capture
Confidence: strong correlation
Severity: warning
Evidence: 153 retransmitted of 1101 outbound TCP segments (13.90%)
Evidence: eBPF observed 161 tcp_retransmit_skb tracepoint events
Evidence: Top retransmitting IPv4 flow: 127.0.0.1:43946 -> 127.0.0.1:40981 had 4 retransmits
Next step: Check packet loss, ECN/congestion signals, peer health, and interface error counters.
```

TCP info example:

```text
Finding 1: TCP RTT was elevated during the capture
Confidence: possible
Severity: warning
Evidence: highest observed TCP RTT was 123.4 ms
Evidence: Top TCP RTT socket: tcp4 10.0.0.3:50001 -> 10.0.0.4:443 state ESTAB had 123.4 ms RTT
Evidence: congestion window was 10 segments
Next step: Check packet loss, congestion window, retransmissions, peer health, and whether the path is congested.
```

When eBPF visibility is missing, evidence uses the feature-level status from
the capture:

```text
Evidence: eBPF tcp_retransmit_events unavailable: permission denied
Evidence: eBPF tcp_retransmit_ipv4_flows disabled
Evidence: eBPF tcp_retransmit_ipv6_flows disabled
```

Comparison example:

```text
Comparison: qdisc-drop-baseline.json -> qdisc-drop-impaired.json

Visibility differences:
- none

Incident-only findings:
- TCP retransmissions were elevated during the capture
- The selected interface qdisc recorded drops or overlimits

Shared findings:
- none

Baseline-only findings:
- none

Key delta changes:
- TCP retransmits: 3411/15204971 outbound segments (0.02%) -> 694/1829 outbound segments (37.94%)
- highest TCP RTT: 12.3 ms -> 123.4 ms
- top NET_RX softirq CPU: CPU14 7.3% of 629844 -> CPU2 92.1% of 8663
- top NET_RX CPU busy: CPU14 50.6% -> CPU2 8.0%
- qdisc drops: 0 -> 882
- qdisc overlimits: 0 -> 0
- interface drops: 0 -> 0
- interface errors: 0 -> 0
```

## Development commands

```sh
make test
make build
make fmt
make generate
```

`make generate` regenerates the committed eBPF Go bindings and embedded BPF
object:

```sh
go generate ./internal/ebpfcollector
```

The generated files are committed so users do not need Clang to build the CLI.

## Privileged integration test

The retransmission integration tests load the real `tcp_retransmit_skb` program, create
isolated network namespaces, apply 100% packet loss to each namespace's loopback
device, and verify that the BPF event count increases with matching IPv4 and
IPv6 loopback flow entries. They do not modify the host network namespace.

The connect-latency integration tests load the connect kprobes and state-change
tracepoint, create IPv4/IPv6 loopback connections, and verify that latency
buckets increase. `make test-integration` runs both test groups.

The immediate-error integration test runs native IPv4/IPv6 connect syscalls in
isolated network namespaces with loopback enabled and no external routes. It
requires `ENETUNREACH`, verifies exactly 10 negative returns per family using a
process-filtered collector, and checks invocation/start-map cleanup before
closing each socket. It is also included in `make test-integration`.

Requirements:

- Linux
- root privileges
- `unshare`
- `ip` and `tc` from iproute2

Run:

```sh
make test-integration
```

Equivalent direct command:

```sh
sudo env NETDIAG_ROOT_TESTS=1 /usr/local/go/bin/go test -count=1 -v ./internal/ebpfcollector -run '^TestTCP(Retransmit|ConnectLatency).*Integration$'
```

Regular `make test` remains unprivileged and skips these integration tests.

## Controlled experiments

Run the reproducible isolated `tc netem` experiment with:

```sh
make experiment-loss
```

The experiment records host procfs and eBPF retransmission evidence without
applying loss to an existing host interface. See
[docs/experiments/tcp-loss.md](experiments/tcp-loss.md) for setup,
configuration, expected evidence and visibility limitations.

Run the CPU-contention experiment with:

```sh
make experiment-cpu-contention
```

It records a baseline capture and an impaired capture with a CPU burner pinned
to the target receive CPU. See
[docs/experiments/cpu-contention.md](experiments/cpu-contention.md) for
parameters, expected evidence and tuning guidance.

Run the qdisc-drop collection experiment with:

```sh
make experiment-qdisc-drop
```

It records a baseline capture and an impaired capture with a tiny delayed netem
queue on a temporary host veth. See
[docs/experiments/qdisc-drop.md](experiments/qdisc-drop.md) for expected
raw qdisc evidence and tuning guidance.

Run the TCP receive-queue experiment with:

```sh
make experiment-rx-queue
```

It records a loopback TCP connection where the server accepts but does not read.
See [docs/experiments/tcp-rx-queue.md](experiments/tcp-rx-queue.md) for
expected socket queue evidence and tuning guidance.

Run the TCP RTT delay experiment with:

```sh
make experiment-rtt-delay
```

It records baseline and delayed veth captures with `--tcp-info` enabled and
validates the elevated TCP RTT finding. See
[docs/experiments/tcp-rtt-delay.md](experiments/tcp-rtt-delay.md) for
expected RTT evidence and visibility limits.

Run the TCP connect-latency experiment with:

```sh
make experiment-connect-latency
```

It runs `netdiag-workload client --new-connection` against a temporary
namespace workload and validates that `tc netem delay` increases connect
latency in both workload timing and recorded eBPF histogram deltas. It saves
baseline/impaired JSON captures, analysis reports and a comparison. The default
delay is 150 ms; set `STRICT=1` to require the expected histogram shift. See
[docs/experiments/connect-latency.md](experiments/connect-latency.md) for
expected output and visibility limits.

Validate tracked TCP closes before establishment with:

```sh
make experiment-connect-refused
```

It compares successful loopback connects against refused connects to a bound,
non-listening port, saving captures, analysis and comparison reports. See
[the refused-connect experiment](experiments/tcp-connect-refused.md) for
strict validation and host-wide visibility limits.

Validate immediate TCP connect errors with:

```sh
make experiment-connect-immediate
```

It compares successful loopback connects against unroutable IPv4 connects in a
temporary network namespace. See [the immediate-error experiment](experiments/tcp-connect-immediate.md)
for expected function-return deltas and validation options.

## Capture overhead benchmark

Run the unprivileged recorder benchmark with:

```sh
make benchmark
```

Run the privileged eBPF-enabled recorder benchmark with:

```sh
make benchmark-ebpf
```

Set `INTERFACE` to include interface, IRQ and qdisc collectors:

```sh
INTERFACE=eth0 make benchmark
```

See [docs/benchmarks/capture-overhead.md](benchmarks/capture-overhead.md)
for the test matrix, privileged eBPF mode and interpretation limits.

Run the end-to-end workload impact benchmark with:

```sh
make benchmark-workload-impact
```

This compares local HTTP throughput with and without `netdiag record` running
against an isolated veth workload driven by the `netdiag-workload` benchmark
binary. See
[docs/benchmarks/workload-impact.md](benchmarks/workload-impact.md) for
method, tuning and interpretation limits.

## Discovery documentation

The [Phase 0 discovery package](discovery/README.md) contains the initial
NGINX proxy workload, diagnostic hypotheses, controlled incident narratives,
artifact and interview templates, privacy policy, and provisional NIC driver
targets.

The [Phase 2 status note](phase2-status.md) summarizes current per-flow
TCP and scheduler attribution evidence, remaining gaps, operator guidance and
the next engineering direction.

## Limitations

- eBPF retransmit and connect observations are host-wide. Bounded IPv4/IPv6
  retransmit flow counters are not scoped to the selected interface or process.
  Per-flow entries are capped per sample by `--max-ebpf-flows`.
- Procfs TCP counters are network-namespace scoped while the eBPF counter is
  host-wide, so their retransmission deltas need not match.
- Counter correlation does not locate latency precisely inside the kernel path.
- TCP connect probes support x86-64 only. Other architectures report the
  collector as unavailable.
- Qdisc collection depends on `tc` and netlink access.
- NUMA placement needs a physical interface whose node the kernel reports.
  Bonds, bridges, VLANs, virtio devices and many single-socket machines do not
  report one. Interrupt counts can understate remote work under heavy load,
  when the kernel polls instead of taking interrupts.
- NUMA page counters record where memory was allocated, not where it was later
  accessed. They stay at zero when the `vm.numa_stat` sysctl is 0, which is
  reported as unavailable.
- IRQ-to-interface matching depends on kernel/driver naming and sysfs metadata.
- CPU concentration findings are conservative correlations, not proof that CPU
  contention caused latency.
- Queue-level NIC driver counters are deferred to Phase 4.
- No packet payloads are collected by default.

See [ROADMAP.md](../ROADMAP.md) for product scope and implementation milestones.

