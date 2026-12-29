package analysis

import (
	"strings"
	"testing"

	"github.com/eraycep/netdiag/internal/model"
)

// numaRecording has CPUs 0-1 on node 0 and CPUs 2-3 on node 1. The interface is
// on node 0, and growth is the interrupt count increase on each CPU.
func numaRecording(growth ...uint64) model.Recording {
	node := 0
	r := model.Recording{Version: model.FormatVersion, Interface: "eth0", NUMA: &model.NUMATopology{
		InterfaceNode: &node,
		Nodes:         []model.NUMANode{{Node: 0, CPUs: []int{0, 1}}, {Node: 1, CPUs: []int{2, 3}}},
	}}
	for i := uint64(0); i < 3; i++ {
		counts := make([]uint64, len(growth))
		for cpu, g := range growth {
			counts[cpu] = 5000 + g*i/2 // Counts before the capture must not matter.
		}
		r.Samples = append(r.Samples, model.Sample{ElapsedNanos: int64(i+1) * 1e9, IRQ: model.IRQStats{IRQs: []model.IRQLineStats{
			{IRQ: "32", Name: "eth0-TxRx-0", CPUs: []int{0, 1, 2, 3}, Counts: counts},
		}}})
	}
	return r
}

func TestNUMAInterruptFinding(t *testing.T) {
	tests := []struct {
		name   string
		growth []uint64
		want   bool
	}{
		{"mostly remote", []uint64{100, 0, 900, 1000}, true},
		{"mostly local", []uint64{900, 1000, 100, 0}, false},
		{"too few interrupts", []uint64{0, 0, 900, 0}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := Analyze(numaRecording(tt.growth...))
			if err != nil {
				t.Fatal(err)
			}
			// It is informational and must not replace the no-anomaly result.
			if !strings.Contains(findings[0].Summary, "No network anomaly") {
				t.Fatalf("no-anomaly result missing: %+v", findings)
			}
			if got := len(findings) == 2; got != tt.want {
				t.Fatalf("NUMA finding = %v, want %v: %+v", got, tt.want, findings)
			}
			if tt.want {
				f := findings[1]
				evidence := strings.Join(f.Evidence, "\n")
				if f.Severity != "info" || !strings.Contains(evidence, "1900 of 2000 eth0 interrupts (95.0%)") || !strings.Contains(evidence, "IRQ 32") {
					t.Fatalf("unexpected finding: %+v", f)
				}
			}
		})
	}
}

func TestNUMAInterruptsUnavailable(t *testing.T) {
	if measureNUMAInterrupts(numaRecording(0, 0, 2000, 0)) == nil {
		t.Fatal("control recording should be measurable")
	}
	tests := map[string]func(*model.Recording){
		"old recording":    func(r *model.Recording) { r.NUMA = nil },
		"unknown node":     func(r *model.Recording) { r.NUMA.InterfaceNode = nil },
		"single node":      func(r *model.Recording) { r.NUMA.Nodes = []model.NUMANode{{Node: 0, CPUs: []int{0, 1, 2, 3}}} },
		"no local CPUs":    func(r *model.Recording) { *r.NUMA.InterfaceNode = 7 },
		"unmapped CPU":     func(r *model.Recording) { r.NUMA.Nodes[1].CPUs = []int{3} },
		"missing sample":   func(r *model.Recording) { r.Samples[1].IRQ = model.IRQStats{} },
		"counter reset":    func(r *model.Recording) { r.Samples[1].IRQ.IRQs[0].Counts[2] = 1 },
		"CPU set changed":  func(r *model.Recording) { r.Samples[2].IRQ.IRQs[0].CPUs = []int{0, 1, 2, 4} },
		"IRQ changed":      func(r *model.Recording) { r.Samples[2].IRQ.IRQs[0].IRQ = "33" },
		"malformed counts": func(r *model.Recording) { r.Samples[0].IRQ.IRQs[0].Counts = nil },
		"IRQs unavailable": func(r *model.Recording) {
			r.Collectors = []model.CollectorManifest{{CollectorName: "proc_interrupts", Status: model.CollectorUnavailable}}
		},
		"NUMA unavailable": func(r *model.Recording) {
			r.Collectors = []model.CollectorManifest{{CollectorName: "numa_topology", Status: model.CollectorUnavailable}}
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			r := numaRecording(0, 0, 2000, 0)
			change(&r)
			if got := measureNUMAInterrupts(r); got != nil {
				t.Fatalf("got %+v, want nil", got)
			}
		})
	}
}

func TestCompareNUMAInterrupts(t *testing.T) {
	find := func(baseline, incident model.Recording) *KeyDeltaChange {
		t.Helper()
		c, err := Compare(baseline, incident)
		if err != nil {
			t.Fatal(err)
		}
		for i := range c.KeyDeltaChanges {
			if c.KeyDeltaChanges[i].Name == "remote NUMA interrupts" {
				return &c.KeyDeltaChanges[i]
			}
		}
		return nil
	}
	old := numaRecording(0, 0, 2000, 0)
	old.NUMA = nil
	got := find(numaRecording(2000, 0, 0, 0), numaRecording(0, 0, 2000, 0))
	if got == nil || got.BaselineDisplay != "0/2000 interrupts (0.0%)" || got.IncidentDisplay != "2000/2000 interrupts (100.0%)" {
		t.Fatalf("unexpected change: %+v", got)
	}
	if got := find(old, numaRecording(0, 0, 2000, 0)); got == nil || got.BaselineDisplay != "unavailable" {
		t.Fatalf("old baseline: %+v", got)
	}
	if got := find(old, old); got != nil {
		t.Fatalf("line should be omitted without NUMA data: %+v", got)
	}
}

func TestNUMACPUEvidence(t *testing.T) {
	r := numaRecording(0, 0, 0, 0)
	if got := strings.Join(numaCPUEvidence(r, 3), ""); got != "CPU3 is on NUMA node 1; eth0 is attached to node 0" {
		t.Fatalf("got %q", got)
	}
	r.NUMA = nil
	if got := numaCPUEvidence(r, 3); got != nil {
		t.Fatalf("got %q without topology", got)
	}
}
