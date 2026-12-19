# Immediate TCP connect error experiment

Run:

```sh
make experiment-connect-immediate
```

The script creates an ephemeral network namespace with loopback enabled and no
external routes. It records 20 successful IPv4 loopback connects for the
baseline, then 20 attempts to `198.51.100.1:18080`. Every impaired attempt must
return `ENETUNREACH`; unexpected outcomes fail the experiment. The namespace
disappears when its processes exit; host routes and interfaces are untouched.

Requirements: Linux, root with network namespace and BPF/kprobe/tracepoint
capabilities, `unshare`, `ip`, Python 3 and a built `bin/netdiag`.

Outputs:

- `tcp-connect-immediate-baseline.json` and `tcp-connect-immediate-impaired.json`
- `tcp-connect-immediate-baseline.txt` and `tcp-connect-immediate-impaired.txt`
- `tcp-connect-immediate-compare.txt`

Override the defaults or require strict validation with:

```sh
sudo env NETDIAG_BIN="$PWD/bin/netdiag" ATTEMPTS=50 INTERVAL=500ms STRICT=1 \
  bash experiments/tcp-connect-immediate.sh "$PWD"
```

The recorder starts one second before traffic and stops after a final one-second
sampling window. Use a short interval (default 500 ms). Captures retain their
restricted permissions; generated files are returned to the invoking sudo user
and ignored by Git.

Expected evidence:

- Baseline `immediate_errors` delta is zero.
- Impaired delta is at least `ATTEMPTS`.
- Only impaired analysis reports “TCP connect functions returned immediate errors”.
- Comparison shows `TCP connect immediate errors: 0 negative function returns -> N negative function returns`.

The checker rejects unavailable counters, missing samples, sampling errors,
counter resets, contaminated baseline counts and missing report evidence.
Validation issues warn by default; `STRICT=1` makes them fatal. Recorder and
workload execution errors always fail.

Although procfs data is scoped to the temporary network namespace, eBPF observes
the entire host. Unrelated negative returns can contaminate the baseline or
increase the impaired count; retry on a quieter host if needed. These counts
measure function returns, not unique failed connections, and are never summed
with `closed_before_established`. Both counters can observe the same attempt.
The controlled workload uses native IPv4; native IPv4/IPv6 return-probe coverage
is also exercised by the root integration test.
