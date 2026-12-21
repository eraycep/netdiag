package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleCaptures(t *testing.T) {
	for _, tc := range []struct {
		dir      string
		evidence string
		changes  []string
	}{
		{
			dir:      "qdisc",
			evidence: "qdisc netem on veth0 recorded 882 drops and 0 overlimits",
			changes: []string{
				"TCP retransmits: 3411/15204971 outbound segments (0.02%) -> 694/1829 outbound segments (37.94%)",
				"qdisc drops: 0 -> 882",
				"interface drops: 0 -> 0",
			},
		},
		{
			dir:      "connect",
			evidence: "264 of 266 completed TCP connects took at least 100 ms (99.2%)",
			changes:  []string{"TCP connect latency: 30735 completed, 0 >=100ms (0.0%) -> 266 completed, 264 >=100ms (99.2%)"},
		},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			dir := filepath.Join("..", "..", "examples", tc.dir)
			baseline := filepath.Join(dir, "baseline.json")
			impaired := filepath.Join(dir, "impaired.json")
			check := func(args []string, expected ...string) {
				t.Helper()
				var err error
				output := captureStdout(t, func() { err = run(args) })
				if err != nil {
					t.Fatal(err)
				}
				for _, want := range expected {
					if !strings.Contains(output, want) {
						t.Errorf("%v missing %q in output:\n%s", args, want, output)
					}
				}
			}
			check([]string{"analyze", baseline}, "No network anomaly was detected")
			check([]string{"analyze", impaired}, tc.evidence)
			check([]string{"compare", baseline, impaired}, tc.changes...)
		})
	}
}
