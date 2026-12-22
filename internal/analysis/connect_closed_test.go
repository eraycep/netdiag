package analysis

import (
	"math"
	"strings"
	"testing"

	"github.com/eraycep/netdiag/internal/model"
)

func closedRecording(counts ...uint64) model.Recording {
	buckets := make([][]uint64, len(counts))
	for i := range buckets {
		buckets[i] = make([]uint64, connectBucketCount)
	}
	r := connectRecording(buckets...)
	for i, count := range counts {
		value := count
		r.Samples[i].EBPF.TCPConnect.ClosedBeforeEstablished = &value
	}
	return r
}

func TestAnalyzeTCPConnectClosed(t *testing.T) {
	for _, tt := range []struct {
		name    string
		counts  []uint64
		want    string
		finding bool
	}{
		{"zero", []uint64{0, 0}, "0", false},
		{"unchanged historical count", []uint64{100, 100}, "0", false},
		{"one new close", []uint64{100, 101}, "1", true},
		{"multiple intervals", []uint64{100, 102, 110}, "10", true},
		{"large counter", []uint64{math.MaxUint64 - 1, math.MaxUint64}, "1", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := closedRecording(tt.counts...)
			findings, err := Analyze(r)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range findings {
				if f.Summary == "Tracked TCP connects closed before establishment" {
					found = true
					if f.Confidence != "possible" || !strings.Contains(strings.Join(f.Evidence, " "), tt.want+" tracked TCP connects") || f.NextStep == "" {
						t.Fatalf("unexpected finding: %+v", f)
					}
				}
			}
			if found != tt.finding {
				t.Fatalf("unexpected findings: %+v", findings)
			}
			if got := tcpConnectClosedDisplay(r); got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestTCPConnectClosedUnavailableAndReset(t *testing.T) {
	for _, name := range []string{"missing first", "missing middle", "missing last", "missing ebpf", "legacy histogram", "sample error", "disabled", "reset then recovery"} {
		t.Run(name, func(t *testing.T) {
			r := closedRecording(10, 12, 20)
			switch name {
			case "missing first":
				r.Samples[0].EBPF.TCPConnect.ClosedBeforeEstablished = nil
			case "missing middle":
				r.Samples[1].EBPF.TCPConnect.ClosedBeforeEstablished = nil
			case "missing last":
				r.Samples[2].EBPF.TCPConnect.ClosedBeforeEstablished = nil
			case "missing ebpf":
				r.Samples[1].EBPF = nil
			case "legacy histogram":
				for i := range r.Samples {
					r.Samples[i].EBPF.TCPConnect.ClosedBeforeEstablished = nil
				}
			case "sample error":
				r.Samples[1].EBPF.FeatureErrors = []model.EBPFFeatureError{{Name: model.EBPFFeatureTCPConnectLatency, Error: "lookup failed"}}
			case "disabled":
				r.EBPFFeatures = []model.EBPFFeatureStatus{{Name: model.EBPFFeatureTCPConnectLatency, Status: model.CollectorDisabled}}
			case "reset then recovery":
				r = closedRecording(10, 0, 20)
			}
			if _, ok := analyzeTCPConnectClosed(r, 2); ok {
				t.Fatal("unexpected finding")
			}
			if got := tcpConnectClosedDisplay(r); !strings.HasPrefix(got, "unavailable") {
				t.Fatalf("got %q", got)
			}
			if name == "reset then recovery" {
				findings, err := Analyze(r)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(strings.Join(findings[0].Evidence, " "), "eBPF TCP closed-before-establishment counter decreased") {
					t.Fatalf("missing reset evidence: %+v", findings)
				}
			}
		})
	}
}

func TestCompareTCPConnectClosed(t *testing.T) {
	baseline, incident := closedRecording(5, 5), closedRecording(20, 30)
	legacy := connectRecording(make([]uint64, 7), make([]uint64, 7))
	for _, tt := range []struct {
		name               string
		baseline, incident model.Recording
		want               string
	}{
		{"delta", baseline, incident, "TCP connects closed before establishment: 0 -> 10"},
		{"legacy", legacy, incident, "TCP connects closed before establishment: unavailable -> 10"},
		{"reset", closedRecording(10, 0), incident, "TCP connects closed before establishment: unavailable (closed-before-establishment counter reset) -> 10"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			comparison, err := Compare(tt.baseline, tt.incident)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(RenderComparison("baseline", "incident", comparison), tt.want) {
				t.Fatal(comparison.KeyDeltaChanges)
			}
			if !containsString(findingSummaries(comparison.IncidentOnlyFindings), "Tracked TCP connects closed before establishment") {
				t.Fatal(comparison.IncidentOnlyFindings)
			}
		})
	}
	c, err := Compare(legacy, legacy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(RenderComparison("old", "old", c), "TCP connects closed before establishment:") {
		t.Fatal("unexpected legacy counter row")
	}
}

func TestConnectCounterAndHistogramAreIndependent(t *testing.T) {
	r := closedRecording(10, 0)
	r.Samples[1].EBPF.TCPConnect.LatencyBuckets[5] = 10
	findings, err := Analyze(r)
	if err != nil {
		t.Fatal(err)
	}
	if !containsString(findingSummaries(findings), "TCP connect latency was elevated during the capture") {
		t.Fatal("close counter reset suppressed valid histogram analysis")
	}
	r = closedRecording(10, 11)
	r.Samples[0].EBPF.TCPConnect.LatencyBuckets = nil
	if _, ok := analyzeTCPConnectClosed(r, 1); !ok {
		t.Fatal("counter unnecessarily depends on histogram availability")
	}
}
