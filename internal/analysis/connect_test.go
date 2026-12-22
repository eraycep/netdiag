package analysis

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/eraycep/netdiag/internal/model"
)

func connectRecording(buckets ...[]uint64) model.Recording {
	r := model.Recording{Version: model.FormatVersion}
	for i, b := range buckets {
		s := model.Sample{Timestamp: time.Unix(int64(i), 0), ElapsedNanos: int64(i) * int64(time.Second)}
		if b != nil {
			s.EBPF = &model.EBPFStats{TCPConnect: &model.EBPFConnectStats{LatencyBuckets: b}}
		}
		r.Samples = append(r.Samples, s)
	}
	return r
}

func TestTCPConnectAnalysisAndDeltas(t *testing.T) {
	tests := []struct {
		name    string
		end     []uint64
		want    bool
		display string
	}{
		{"zero", []uint64{100, 0, 0, 0, 0, 50, 0}, false, "0 completed (slow proportion unavailable)"},
		{"fast", []uint64{200, 0, 0, 0, 0, 50, 0}, false, "100 completed, 0 >=100ms (0.0%)"},
		{"below sample minimum", []uint64{100, 0, 0, 0, 0, 59, 0}, false, "9 completed, 9 >=100ms (100.0%)"},
		{"below slow proportion", []uint64{191, 0, 0, 0, 0, 59, 0}, false, "100 completed, 9 >=100ms (9.0%)"},
		{"at threshold", []uint64{109, 0, 0, 0, 0, 51, 0}, true, "10 completed, 1 >=100ms (10.0%)"},
		{"slow buckets combined", []uint64{100, 0, 0, 0, 0, 55, 5}, true, "10 completed, 10 >=100ms (100.0%)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := connectRecording([]uint64{100, 0, 0, 0, 0, 50, 0}, tt.end)
			findings, err := Analyze(r)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range findings {
				if f.Summary == "TCP connect latency was elevated during the capture" {
					found = true
					if f.Confidence != "possible" || !strings.Contains(strings.Join(f.Evidence, " "), "host-wide") {
						t.Fatalf("wrong finding: %+v", f)
					}
				}
			}
			if found != tt.want {
				t.Fatalf("got %+v", findings)
			}
			if got := tcpConnectDisplay(r); got != tt.display {
				t.Fatalf("got %q want %q", got, tt.display)
			}
		})
	}
}

func TestTCPConnectMissingInvalidAndReset(t *testing.T) {
	zero := []uint64{0, 0, 0, 0, 0, 0, 0}
	end := []uint64{0, 0, 0, 0, 0, 10, 0}
	tests := map[string]model.Recording{
		"old capture":         connectRecording(nil, nil),
		"missing middle":      connectRecording(zero, nil, end),
		"wrong bucket count":  connectRecording(zero, []uint64{1, 2}),
		"reset then recovery": connectRecording([]uint64{0, 0, 0, 0, 0, 5, 0}, zero, end),
		"overflow":            connectRecording(zero, []uint64{math.MaxUint64, 1, 0, 0, 0, 0, 0}),
	}
	failed := connectRecording(zero, end)
	failed.Samples[1].EBPF.FeatureErrors = []model.EBPFFeatureError{{Name: model.EBPFFeatureTCPConnectLatency, Error: "lookup failed"}}
	tests["sample error"] = failed
	disabled := connectRecording(zero, end)
	disabled.EBPFFeatures = []model.EBPFFeatureStatus{{Name: model.EBPFFeatureTCPConnectLatency, Status: model.CollectorDisabled}}
	tests["disabled"] = disabled
	for name, r := range tests {
		t.Run(name, func(t *testing.T) {
			if _, ok := analyzeTCPConnectLatency(r); ok {
				t.Fatal("unexpected slow-connect finding")
			}
			if !strings.HasPrefix(tcpConnectDisplay(r), "unavailable") {
				t.Fatal(tcpConnectDisplay(r))
			}
		})
	}
	findings, err := Analyze(tests["reset then recovery"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(findings[0].Evidence, " "), "eBPF TCP connect latency counter decreased") {
		t.Fatalf("missing reset evidence: %+v", findings)
	}
}

func TestCompareTCPConnectLatency(t *testing.T) {
	zero := []uint64{0, 0, 0, 0, 0, 0, 0}
	baseline := connectRecording(zero, []uint64{100, 0, 0, 0, 0, 0, 0})
	incident := connectRecording(zero, []uint64{0, 0, 0, 0, 0, 10, 0})
	c, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}
	want := "TCP connect latency: 100 completed, 0 >=100ms (0.0%) -> 10 completed, 10 >=100ms (100.0%)"
	if !strings.Contains(RenderComparison("baseline", "incident", c), want) {
		t.Fatal(c.KeyDeltaChanges)
	}
	if !containsString(findingSummaries(c.IncidentOnlyFindings), "TCP connect latency was elevated during the capture") {
		t.Fatal(c.IncidentOnlyFindings)
	}
	old := connectRecording(nil, nil)
	c, err = Compare(old, incident)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(RenderComparison("old", "incident", c), "TCP connect latency: unavailable -> 10 completed") {
		t.Fatal(c.KeyDeltaChanges)
	}
	c, err = Compare(old, old)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(RenderComparison("old", "old", c), "TCP connect latency:") {
		t.Fatal("unexpected row for old recordings")
	}
}
