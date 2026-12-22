package analysis

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/eraycep/netdiag/internal/model"
)

func measuredRecording() model.Recording {
	r := model.Recording{Version: model.FormatVersion}
	for i := uint64(1); i <= 3; i++ {
		r.Samples = append(r.Samples, model.Sample{
			ElapsedNanos: int64(i) * 1e9,
			TCP:          &model.TCPStats{OutSegments: i * 1000, Retransmits: 10},
			TCPSockets:   &model.TCPSocketStats{},
			Interface:    &model.InterfaceStats{RXDropped: 5, TXErrors: 3},
			Qdisc:        model.QdiscStats{Qdiscs: []model.QdiscLineStats{{Interface: "eth0", Kind: "netem", Handle: "1", Drops: 5, Overlimits: 2}}},
			SoftIRQ:      model.SoftIRQStats{CPUs: []model.SoftIRQCPUStats{{CPU: 0, NetRX: i * 1000}}},
			CPU:          model.CPUStats{CPUs: []model.CPUTimeStats{cpuTime(0, i*10, i*90)}},
			EBPF:         &model.EBPFStats{TCPRetransmitEvents: 10},
		})
	}
	return r
}

func TestMissingAndMeasuredZeros(t *testing.T) {
	var missing model.Recording
	if err := json.Unmarshal([]byte(`{"version":7,"samples":[{"elapsed_ns":1},{"elapsed_ns":2}]}`), &missing); err != nil {
		t.Fatal(err)
	}
	c, err := Compare(missing, measuredRecording())
	if err != nil {
		t.Fatal(err)
	}
	output := RenderComparison("missing", "measured", c)
	for _, row := range []string{
		"TCP retransmits: unavailable -> 0/2000 outbound segments (0.00%)",
		"TCP receive queue: unavailable -> 0 B",
		"TCP transmit queue: unavailable -> 0 B",
		"top TCP socket queues: unavailable -> none",
		"qdisc drops: unavailable -> 0",
		"qdisc overlimits: unavailable -> 0",
		"interface drops: unavailable -> 0",
		"interface errors: unavailable -> 0",
	} {
		if !strings.Contains(output, row) {
			t.Errorf("missing %q in %s", row, output)
		}
	}
}

func TestInvalidIntervalsSuppressMisleadingFindingsAndDeltas(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*model.Sample)
		rows   []string
	}{
		{"missing", func(s *model.Sample) {
			s.TCP = nil
			s.Interface = nil
			s.Qdisc = model.QdiscStats{}
			s.SoftIRQ = model.SoftIRQStats{}
			s.TCPSockets = nil
		}, []string{"TCP retransmits", "interface drops", "qdisc drops", "top NET_RX softirq CPU", "TCP receive queue"}},
		{"reset and recovery", func(s *model.Sample) {
			s.TCP.Retransmits = 1
			s.Interface.RXDropped = 1
			s.Qdisc.Qdiscs[0].Drops = 1
			s.SoftIRQ.CPUs[0].NetRX = 1
		}, []string{"TCP retransmits", "interface drops", "qdisc drops", "top NET_RX softirq CPU"}},
		{"qdisc replaced", func(s *model.Sample) { s.Qdisc.Qdiscs[0].Handle = "2" }, []string{"qdisc drops", "qdisc overlimits"}},
		{"cpu reset", func(s *model.Sample) { s.CPU.CPUs[0].User = 1 }, []string{"top NET_RX CPU busy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := measuredRecording()
			tc.change(&r.Samples[1])
			last := &r.Samples[2]
			for _, row := range tc.rows {
				switch row {
				case "TCP retransmits":
					last.TCP.Retransmits += 100
				case "interface drops":
					last.Interface.RXDropped++
				case "qdisc drops":
					last.Qdisc.Qdiscs[0].Drops++
				case "TCP receive queue":
					last.TCPSockets = &model.TCPSocketStats{RXQueue: 100000, NonZeroRXSockets: 1}
				case "top NET_RX softirq CPU", "top NET_RX CPU busy":
					last.CPU.CPUs[0].User = 5000
				}
			}
			c, err := Compare(measuredRecording(), r)
			if err != nil {
				t.Fatal(err)
			}
			for _, finding := range c.IncidentOnlyFindings {
				if !strings.Contains(finding.Summary, "counters reset") {
					t.Errorf("false positive: %s", finding.Summary)
				}
			}
			for _, name := range tc.rows {
				found := false
				for _, row := range c.KeyDeltaChanges {
					if row.Name == name {
						found = true
						if row.IncidentDisplay != "unavailable" || row.BaselineDisplay == "unavailable" {
							t.Errorf("invalid comparison: %+v", row)
						}
					}
				}
				if !found {
					t.Errorf("missing %s", name)
				}
			}
		})
	}
}

func TestFailedEBPFSampleIsNotAResetOrZero(t *testing.T) {
	r := measuredRecording()
	r.Samples[1].EBPF = &model.EBPFStats{FeatureErrors: []model.EBPFFeatureError{{Name: model.EBPFFeatureTCPRetransmitEvents, Error: "read failed"}}}
	r.Samples[2].TCP.Retransmits += 100
	findings, err := Analyze(r)
	if err != nil {
		t.Fatal(err)
	}
	output := Render(findings)
	if len(findings) != 1 || !strings.Contains(output, "TCP retransmissions were elevated") || strings.Contains(output, "eBPF observed") {
		t.Fatalf("misleading evidence: %s", output)
	}
	if !strings.Contains(ebpfFeatureErrorsDisplay(r), "read failed") {
		t.Error("lost transient feature failure")
	}
}

func TestUnavailableCollectorsWithEmptyStats(t *testing.T) {
	r := measuredRecording()
	for _, name := range []string{"tc_qdisc", "interface_stats", "ebpf_tcp_retransmit"} {
		r.Collectors = append(r.Collectors, model.CollectorManifest{CollectorName: name, Status: model.CollectorUnavailable})
	}
	m := measureInterval(r)
	if m.qdiscs != nil || m.iface != nil || m.events != nil {
		t.Errorf("unavailable counters: %+v", m)
	}
	if _, ok := flowSnapshot(r); ok {
		t.Error("unavailable flows reported as observed")
	}
	r.Samples[0].TCPInfo = &model.TCPInfoStats{Sockets: []model.TCPInfoSocket{{State: "ESTAB"}}}
	if _, ok := highestTCPRTTDisplay(measureInterval(r).rtt); ok {
		t.Error("missing RTT reported as zero")
	}
}

func TestIsolatedSignals(t *testing.T) {
	for _, tc := range []struct {
		want   string
		inject func(*model.Sample)
	}{
		{"No network anomaly was detected with the enabled collectors", func(*model.Sample) {}},
		{"TCP retransmissions were elevated during the capture", func(s *model.Sample) { s.TCP.Retransmits += 50 }},
		{"The selected interface qdisc recorded drops or overlimits", func(s *model.Sample) { s.Qdisc.Qdiscs[0].Drops++ }},
		{"The selected interface recorded packet drops or errors", func(s *model.Sample) { s.Interface.TXErrors++ }},
		{"Network receive processing was concentrated on a busy CPU", func(s *model.Sample) { s.CPU.CPUs[0].User += 1000 }},
		{"TCP socket receive queues grew during the capture", func(s *model.Sample) { s.TCPSockets = &model.TCPSocketStats{RXQueue: 100000, NonZeroRXSockets: 1} }},
	} {
		t.Run(tc.want, func(t *testing.T) {
			r := measuredRecording()
			tc.inject(&r.Samples[2])
			got, err := Analyze(r)
			if err != nil || len(got) != 1 || got[0].Summary != tc.want {
				t.Fatalf("findings %v, error %v", findingSummaries(got), err)
			}
		})
	}
}

func TestQdiscTotalDoesNotDoubleCountHierarchy(t *testing.T) {
	line := func(kind, handle, parent string, drops uint64) qdiscDelta {
		return qdiscDelta{current: model.QdiscLineStats{Interface: "eth0", Kind: kind, Handle: handle, Parent: parent}, drops: drops}
	}
	tests := []struct {
		name   string
		deltas []qdiscDelta
		want   uint64
	}{
		// Counts taken from tc output on Linux 6.8.
		{"mq", []qdiscDelta{line("mq", "1", "root", 199), line("netem", "8005", "1:2", 141), line("netem", "8004", "1:1", 58)}, 199},
		{"htb", []qdiscDelta{line("htb", "1", "root", 383), line("pfifo", "10", "1:1", 383)}, 383},
		{"default mq", []qdiscDelta{line("mq", "0", "root", 7), line("fq_codel", "0", ":2", 4), line("fq_codel", "0", ":1", 3)}, 7},
		{"parent without child drops", []qdiscDelta{line("x", "1", "root", 0), line("pfifo", "10", "1:1", 5)}, 5},
		{"root and ingress", []qdiscDelta{line("fq", "1", "root", 2), line("ingress", "ffff", "ffff:fff1", 3)}, 5},
		{"three levels", []qdiscDelta{line("mq", "1", "root", 9), line("htb", "2", "1:1", 9), line("pfifo", "3", "2:1", 9)}, 9},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := qdiscTotal(tt.deltas, func(d qdiscDelta) uint64 { return d.drops }); got != tt.want {
				t.Fatalf("got %d drops, want %d", got, tt.want)
			}
		})
	}
}
