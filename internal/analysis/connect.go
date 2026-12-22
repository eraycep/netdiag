package analysis

import (
	"fmt"
	"math"

	"github.com/eraycep/netdiag/internal/model"
)

const connectBucketCount = 7

type connectInterval struct {
	completed uint64
	slow      uint64
	problem   string
}

func connectBuckets(sample model.Sample) ([]uint64, bool) {
	if sample.EBPF == nil || sample.EBPF.TCPConnect == nil {
		return nil, false
	}
	for _, failure := range sample.EBPF.FeatureErrors {
		if failure.Name == model.EBPFFeatureTCPConnectLatency {
			return nil, false
		}
	}
	buckets := sample.EBPF.TCPConnect.LatencyBuckets
	return buckets, len(buckets) == connectBucketCount
}

// Require continuous valid observations so a missing sample cannot hide a reset.
func tcpConnectInterval(r model.Recording) connectInterval {
	if feature, ok := findEBPFFeature(r, model.EBPFFeatureTCPConnectLatency); ok && feature.Status != model.CollectorEnabled {
		return connectInterval{problem: "unavailable"}
	}
	if len(r.Samples) < 2 {
		return connectInterval{problem: "unavailable"}
	}
	first, ok := connectBuckets(r.Samples[0])
	if !ok {
		return connectInterval{problem: "unavailable"}
	}
	previous := first
	for _, sample := range r.Samples[1:] {
		current, ok := connectBuckets(sample)
		if !ok {
			return connectInterval{problem: "unavailable (missing or invalid connect sample)"}
		}
		for i := range current {
			if current[i] < previous[i] {
				return connectInterval{problem: "unavailable (connect counter reset)"}
			}
		}
		previous = current
	}
	var result connectInterval
	for i, value := range previous {
		growth := value - first[i]
		if growth > math.MaxUint64-result.completed {
			return connectInterval{problem: "unavailable (connect count overflow)"}
		}
		result.completed += growth
		if i >= 5 {
			result.slow += growth
		}
	}
	return result
}

func (s connectInterval) slowPercent() float64 {
	if s.completed == 0 {
		return 0
	}
	return 100 * float64(s.slow) / float64(s.completed)
}

func analyzeTCPConnectLatency(r model.Recording) (Finding, bool) {
	s := tcpConnectInterval(r)
	if s.problem != "" || s.completed < 10 || s.slowPercent() < 10 {
		return Finding{}, false
	}
	return Finding{
		Severity: "warning", Confidence: "possible",
		Summary: "TCP connect latency was elevated during the capture",
		Evidence: []string{
			fmt.Sprintf("%d of %d completed TCP connects took at least 100 ms (%.1f%%)", s.slow, s.completed, s.slowPercent()),
			"kernel connect-to-established timing is host-wide and includes IPv4 and IPv6; failed and incomplete connects are excluded",
		},
		NextStep: "Check handshake retransmissions, path delay, server listen backlog, and peer health; correlate with workload connect latency.",
	}, true
}

func tcpConnectDisplay(r model.Recording) string {
	s := tcpConnectInterval(r)
	if s.problem != "" {
		return s.problem
	}
	if s.completed == 0 {
		return "0 completed (slow proportion unavailable)"
	}
	return fmt.Sprintf("%d completed, %d >=100ms (%.1f%%)", s.completed, s.slow, s.slowPercent())
}

func hasTCPConnectEvidence(r model.Recording) bool {
	if _, ok := findEBPFFeature(r, model.EBPFFeatureTCPConnectLatency); ok {
		return true
	}
	for _, sample := range r.Samples {
		if sample.EBPF != nil && sample.EBPF.TCPConnect != nil {
			return true
		}
	}
	return false
}
