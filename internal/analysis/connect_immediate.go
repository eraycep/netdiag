package analysis

import (
	"fmt"
	"strconv"

	"github.com/eraycep/netdiag/internal/model"
)

func connectImmediateCount(sample model.Sample) (uint64, bool) {
	if sample.EBPF == nil || sample.EBPF.TCPConnect == nil || sample.EBPF.TCPConnect.ImmediateErrors == nil {
		return 0, false
	}
	for _, failure := range sample.EBPF.FeatureErrors {
		if failure.Name == model.EBPFFeatureTCPConnectLatency {
			return 0, false
		}
	}
	return *sample.EBPF.TCPConnect.ImmediateErrors, true
}

func tcpConnectImmediateDelta(r model.Recording) (uint64, string) {
	if feature, ok := findEBPFFeature(r, model.EBPFFeatureTCPConnectLatency); ok && feature.Status != model.CollectorEnabled {
		return 0, "unavailable"
	}
	if len(r.Samples) < 2 {
		return 0, "unavailable"
	}
	first, ok := connectImmediateCount(r.Samples[0])
	if !ok {
		return 0, "unavailable"
	}
	previous := first
	for _, sample := range r.Samples[1:] {
		current, ok := connectImmediateCount(sample)
		if !ok {
			return 0, "unavailable (missing immediate-error sample)"
		}
		if current < previous {
			return 0, "unavailable (immediate-error counter reset)"
		}
		previous = current
	}
	return previous - first, ""
}

func analyzeTCPConnectImmediate(r model.Recording, seconds float64) (Finding, bool) {
	count, problem := tcpConnectImmediateDelta(r)
	if problem != "" || count == 0 {
		return Finding{}, false
	}
	return Finding{
		Summary:  "TCP connect functions returned immediate errors",
		Severity: "warning", Confidence: "possible",
		Evidence: []string{
			fmt.Sprintf("%d negative tcp_v4_connect/tcp_v6_connect function returns over %.1f seconds", count, seconds),
			"host-wide function-return count, not unique failed connections; nested calls and closed-before-establishment counts can overlap and must not be summed",
		},
		NextStep: "Check application connect errno values, routing and local network configuration; correlate with peer health before assigning a cause.",
	}, true
}

func tcpConnectImmediateDisplay(r model.Recording) string {
	count, problem := tcpConnectImmediateDelta(r)
	if problem != "" {
		return problem
	}
	return strconv.FormatUint(count, 10) + " negative function returns"
}

func hasTCPConnectImmediateEvidence(r model.Recording) bool {
	for _, sample := range r.Samples {
		if sample.EBPF != nil && sample.EBPF.TCPConnect != nil && sample.EBPF.TCPConnect.ImmediateErrors != nil {
			return true
		}
	}
	return false
}
