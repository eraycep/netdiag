package analysis

import (
	"fmt"
	"strconv"

	"github.com/eraycep/netdiag/internal/model"
)

func connectClosedCount(sample model.Sample) (uint64, bool) {
	if sample.EBPF == nil || sample.EBPF.TCPConnect == nil || sample.EBPF.TCPConnect.ClosedBeforeEstablished == nil {
		return 0, false
	}
	for _, failure := range sample.EBPF.FeatureErrors {
		if failure.Name == model.EBPFFeatureTCPConnectLatency {
			return 0, false
		}
	}
	return *sample.EBPF.TCPConnect.ClosedBeforeEstablished, true
}

// The counter has its own availability: legacy histograms can lack this field.
// Require every sample so a gap cannot hide a counter reset.
func tcpConnectClosedDelta(r model.Recording) (uint64, string) {
	if feature, ok := findEBPFFeature(r, model.EBPFFeatureTCPConnectLatency); ok && feature.Status != model.CollectorEnabled {
		return 0, "unavailable"
	}
	if len(r.Samples) < 2 {
		return 0, "unavailable"
	}
	first, ok := connectClosedCount(r.Samples[0])
	if !ok {
		return 0, "unavailable"
	}
	previous := first
	for _, sample := range r.Samples[1:] {
		current, ok := connectClosedCount(sample)
		if !ok {
			return 0, "unavailable (missing closed-before-establishment sample)"
		}
		if current < previous {
			return 0, "unavailable (closed-before-establishment counter reset)"
		}
		previous = current
	}
	return previous - first, ""
}

func analyzeTCPConnectClosed(r model.Recording, seconds float64) (Finding, bool) {
	count, problem := tcpConnectClosedDelta(r)
	if problem != "" || count == 0 {
		return Finding{}, false
	}
	return Finding{
		Summary:  "Tracked TCP connects closed before establishment",
		Severity: "warning", Confidence: "possible",
		Evidence: []string{
			fmt.Sprintf("%d tracked TCP connects closed before establishment over %.1f seconds", count, seconds),
			"host-wide IPv4/IPv6 counter; does not distinguish refusal, timeout or cancellation and may miss immediate errors or evicted starts",
		},
		NextStep: "Check connection refusal, handshake timeouts and client cancellations; correlate with application errors and peer health.",
	}, true
}

func tcpConnectClosedDisplay(r model.Recording) string {
	count, problem := tcpConnectClosedDelta(r)
	if problem != "" {
		return problem
	}
	return strconv.FormatUint(count, 10)
}

func hasTCPConnectClosedEvidence(r model.Recording) bool {
	for _, sample := range r.Samples {
		if sample.EBPF != nil && sample.EBPF.TCPConnect != nil && sample.EBPF.TCPConnect.ClosedBeforeEstablished != nil {
			return true
		}
	}
	return false
}
