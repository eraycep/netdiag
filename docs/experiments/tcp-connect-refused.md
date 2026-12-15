# Refused TCP connect experiment

Run after building with:

```sh
make experiment-connect-refused
```

This validates the recorder → analyzer → comparison path for tracked sockets
closed before establishment. The baseline makes 20 successful IPv4 loopback
connections. The impaired run makes 20 connections to a port kept bound without
listening. This reserves the port while reliably producing connection refusals.
It does not change interface configuration or firewall rules.

Requirements: Linux, root with BPF/kprobe/tracepoint access, Python 3, and a built
`bin/netdiag`. No HTTP workload binary is required by the script.

Outputs in the project directory:

- `tcp-connect-refused-baseline.json` and `tcp-connect-refused-impaired.json`
- `tcp-connect-refused-baseline.txt` and `tcp-connect-refused-impaired.txt`
- `tcp-connect-refused-compare.txt`

Override parameters or require strict validation with:

```sh
sudo env NETDIAG_BIN="$PWD/bin/netdiag" ATTEMPTS=50 INTERVAL=500ms STRICT=1 \
  bash experiments/tcp-connect-refused.sh "$PWD"
```

Recordings begin one second before traffic; the script allows another second
after traffic for a final sample before flushing. Use a short sampling interval
(default 500 ms). The recorder has a fallback duration of `ATTEMPTS * 2 + 15`
seconds. Generated captures keep their restricted permissions and output files
are returned to the invoking sudo user. Captures and reports are ignored by Git.

Expected evidence:

- Baseline counter delta is zero and has no tracked-close finding.
- Impaired counter delta is at least `ATTEMPTS`.
- Impaired analysis reports “Tracked TCP connects closed before establishment”.
- Comparison shows `TCP connects closed before establishment: 0 -> N`.

The validator rejects missing/invalid counters, sample errors, resets and
insufficient samples. Validation failures warn by default; `STRICT=1` exits
nonzero. Workload/recorder execution errors always fail the experiment.

The counter is host-wide, so unrelated failures can contaminate the baseline or
increase the impaired count. Retry on a quieter host if the baseline is not
clean. Successful-connect latency remains separate; this experiment does not
classify every tracked close as refusal or measure failure latency. Immediate
errors without a close-state transition and starts lost to eviction are outside
the counter's coverage.
