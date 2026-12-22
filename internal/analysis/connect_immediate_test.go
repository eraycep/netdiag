package analysis

import (
	"math"
	"strings"
	"testing"

	"github.com/eraycep/netdiag/internal/model"
)

func immediateRecording(counts ...uint64) model.Recording {
	r := closedRecording(counts...)
	for i := range r.Samples {
		c := r.Samples[i].EBPF.TCPConnect
		c.ImmediateErrors, c.ClosedBeforeEstablished = c.ClosedBeforeEstablished, nil
	}
	return r
}

func TestAnalyzeTCPConnectImmediate(t *testing.T) {
	for _, tt := range []struct {
		counts  []uint64
		want    string
		finding bool
	}{
		{[]uint64{0, 0}, "0", false},
		{[]uint64{100, 100}, "0", false},
		{[]uint64{100, 101}, "1", true},
		{[]uint64{100, 102, 110}, "10", true},
		{[]uint64{math.MaxUint64 - 1, math.MaxUint64}, "1", true},
	} {
		r := immediateRecording(tt.counts...)
		findings, err := Analyze(r)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range findings {
			if f.Summary == "TCP connect functions returned immediate errors" {
				found = true
				if !strings.Contains(strings.Join(f.Evidence, " "), tt.want+" negative tcp_v4_connect") || !strings.Contains(strings.Join(f.Evidence, " "), "not unique failed connections") || f.NextStep == "" {
					t.Fatalf("incorrect finding: %+v", f)
				}
			}
		}
		if found != tt.finding {
			t.Fatal(findings)
		}
		if got := tcpConnectImmediateDisplay(r); got != tt.want+" negative function returns" {
			t.Fatal(got)
		}
	}
}

func TestTCPConnectImmediateUnavailableAndReset(t *testing.T) {
	for _, name := range []string{"first", "middle", "last", "ebpf", "connect", "legacy", "error", "disabled", "reset"} {
		t.Run(name, func(t *testing.T) {
			r := immediateRecording(10, 12, 20)
			switch name {
			case "first":
				r.Samples[0].EBPF.TCPConnect.ImmediateErrors = nil
			case "middle":
				r.Samples[1].EBPF.TCPConnect.ImmediateErrors = nil
			case "last":
				r.Samples[2].EBPF.TCPConnect.ImmediateErrors = nil
			case "ebpf":
				r.Samples[1].EBPF = nil
			case "connect":
				r.Samples[1].EBPF.TCPConnect = nil
			case "legacy":
				r = closedRecording(0, 5)
			case "error":
				r.Samples[1].EBPF.FeatureErrors = []model.EBPFFeatureError{{Name: model.EBPFFeatureTCPConnectLatency, Error: "lookup failed"}}
			case "disabled":
				r.EBPFFeatures = []model.EBPFFeatureStatus{{Name: model.EBPFFeatureTCPConnectLatency, Status: model.CollectorDisabled}}
			case "reset":
				r = immediateRecording(10, 0, 20)
			}
			if _, ok := analyzeTCPConnectImmediate(r, 2); ok {
				t.Fatal("unexpected finding")
			}
			if got := tcpConnectImmediateDisplay(r); !strings.HasPrefix(got, "unavailable") {
				t.Fatal(got)
			}
			if name == "reset" {
				findings, err := Analyze(r)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(strings.Join(findings[0].Evidence, " "), "eBPF TCP immediate-error counter decreased") {
					t.Fatal(findings)
				}
			}
		})
	}
}

func TestCompareTCPConnectImmediate(t *testing.T) {
	legacy := closedRecording(0, 0)
	for _, tt := range []struct {
		base model.Recording
		want string
	}{
		{immediateRecording(10, 10), "0 negative function returns"},
		{legacy, "unavailable"},
		{immediateRecording(10, 0), "unavailable (immediate-error counter reset)"},
	} {
		c, err := Compare(tt.base, immediateRecording(50, 70))
		if err != nil {
			t.Fatal(err)
		}
		want := "TCP connect immediate errors: " + tt.want + " -> 20 negative function returns"
		if !strings.Contains(RenderComparison("base", "incident", c), want) {
			t.Fatal(c.KeyDeltaChanges)
		}
		if !containsString(findingSummaries(c.IncidentOnlyFindings), "TCP connect functions returned immediate errors") {
			t.Fatal(c.IncidentOnlyFindings)
		}
	}
	c, err := Compare(legacy, legacy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(RenderComparison("old", "old", c), "TCP connect immediate errors:") {
		t.Fatal("unexpected legacy row")
	}
}

func TestImmediateAndClosedCountersStaySeparate(t *testing.T) {
	r := immediateRecording(10, 13)
	for i, value := range []uint64{20, 25} {
		v := value
		r.Samples[i].EBPF.TCPConnect.ClosedBeforeEstablished = &v
	}
	if got := tcpConnectImmediateDisplay(r); got != "3 negative function returns" {
		t.Fatal(got)
	}
	if got := tcpConnectClosedDisplay(r); got != "5" {
		t.Fatal(got)
	}
	r.Samples[0].EBPF.TCPConnect.LatencyBuckets = nil
	if _, ok := analyzeTCPConnectImmediate(r, 1); !ok {
		t.Fatal("immediate count incorrectly depends on histogram")
	}
}
