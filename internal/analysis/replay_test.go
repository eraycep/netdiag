package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/eraycep/netdiag/internal/model"
)

// Replay local experiment output without committing endpoint or host data.
// A baseline can have unrelated activity. Check the signal the experiment
// controls and report other findings for review.
func TestExperimentReplay(t *testing.T) {
	dir := os.Getenv("NETDIAG_REPLAY_DIR")
	if dir == "" {
		t.Skip("set NETDIAG_REPLAY_DIR to the directory containing experiment captures")
	}
	read := func(t *testing.T, name string) model.Recording {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var r model.Recording
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return r
	}
	for _, tc := range []struct {
		name, target string
		paired       bool
	}{
		{"cpu-contention", "Network receive processing was concentrated on a busy CPU", true},
		{"process-sched-delay", "Selected process accumulated runqueue wait time", true},
		{"qdisc-drop", "The selected interface qdisc recorded drops or overlimits", true},
		{"tcp-rtt-delay", "TCP RTT was elevated during the capture", true},
		{"connect-latency", "TCP connect latency was elevated during the capture", true},
		{"tcp-connect-refused", "Tracked TCP connects closed before establishment", true},
		{"tcp-connect-immediate", "TCP connect functions returned immediate errors", true},
		{"tcp-rx-queue", "TCP socket receive queues grew during the capture", false},
		{"loss-capture", "TCP retransmissions were elevated during the capture", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.paired {
				findings, err := Analyze(read(t, tc.name))
				if err != nil {
					t.Fatal(err)
				}
				if !containsString(findingSummaries(findings), tc.target) {
					t.Errorf("missing %q, got %v", tc.target, findingSummaries(findings))
				}
				return
			}
			c, err := Compare(read(t, tc.name+"-baseline"), read(t, tc.name+"-impaired"))
			if err != nil {
				t.Fatal(err)
			}
			if !containsString(findingSummaries(c.IncidentOnlyFindings), tc.target) {
				t.Errorf("expected %q only after impairment", tc.target)
			}
			t.Logf("baseline only %v, shared %v, impaired only %v", findingSummaries(c.BaselineOnlyFindings), findingSummaries(c.SharedFindings), findingSummaries(c.IncidentOnlyFindings))
		})
	}
}
