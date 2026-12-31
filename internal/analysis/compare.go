package analysis

import (
	"fmt"
	"sort"
	"strings"

	"github.com/eraycep/netdiag/internal/model"
)

type Comparison struct {
	VisibilityDifferences []VisibilityDifference
	IncidentOnlyFindings  []Finding
	SharedFindings        []Finding
	BaselineOnlyFindings  []Finding
	KeyDeltaChanges       []KeyDeltaChange
}

type VisibilityDifference struct {
	Collector string
	Baseline  model.CollectorStatus
	Incident  model.CollectorStatus
}

type KeyDeltaChange struct {
	Name            string
	BaselineDisplay string
	IncidentDisplay string
}

func Compare(baseline, incident model.Recording) (Comparison, error) {
	baselineFindings, baselineMetrics, err := analyzeRecording(baseline)
	if err != nil {
		return Comparison{}, fmt.Errorf("analyze baseline: %w", err)
	}
	incidentFindings, incidentMetrics, err := analyzeRecording(incident)
	if err != nil {
		return Comparison{}, fmt.Errorf("analyze incident: %w", err)
	}

	return Comparison{
		VisibilityDifferences: compareVisibility(baseline.Collectors, incident.Collectors),
		IncidentOnlyFindings:  findingDifference(incidentFindings, baselineFindings),
		SharedFindings:        sharedFindings(baselineFindings, incidentFindings),
		BaselineOnlyFindings:  findingDifference(baselineFindings, incidentFindings),
		KeyDeltaChanges:       compareKeyDeltas(baseline, incident, baselineMetrics, incidentMetrics),
	}, nil
}

func RenderComparison(baselinePath, incidentPath string, c Comparison) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Comparison: %s -> %s\n\n", baselinePath, incidentPath)

	b.WriteString("Visibility differences:\n")
	if len(c.VisibilityDifferences) == 0 {
		b.WriteString("- none\n")
	} else {
		for _, diff := range c.VisibilityDifferences {
			fmt.Fprintf(&b, "- %s: %s -> %s\n", diff.Collector, diff.Baseline, diff.Incident)
		}
	}
	b.WriteByte('\n')

	renderFindingList(&b, "Incident-only findings", c.IncidentOnlyFindings)
	renderFindingList(&b, "Shared findings", c.SharedFindings)
	renderFindingList(&b, "Baseline-only findings", c.BaselineOnlyFindings)

	b.WriteString("Key delta changes:\n")
	if len(c.KeyDeltaChanges) == 0 {
		b.WriteString("- none\n")
	} else {
		for _, change := range c.KeyDeltaChanges {
			fmt.Fprintf(&b, "- %s: %s -> %s\n", change.Name, change.BaselineDisplay, change.IncidentDisplay)
		}
	}

	return b.String()
}

func renderFindingList(b *strings.Builder, title string, findings []Finding) {
	fmt.Fprintf(b, "%s:\n", title)
	if len(findings) == 0 {
		b.WriteString("- none\n\n")
		return
	}
	for _, finding := range findings {
		fmt.Fprintf(b, "- %s\n", finding.Summary)
	}
	b.WriteByte('\n')
}

func compareVisibility(baseline, incident []model.CollectorManifest) []VisibilityDifference {
	baselineByName := make(map[string]model.CollectorStatus, len(baseline))
	for _, collector := range baseline {
		baselineByName[collector.CollectorName] = collector.Status
	}

	var differences []VisibilityDifference
	seen := make(map[string]struct{}, len(incident))
	for _, collector := range incident {
		seen[collector.CollectorName] = struct{}{}
		baselineStatus, ok := baselineByName[collector.CollectorName]
		if !ok {
			baselineStatus = model.CollectorUnavailable
		}
		if baselineStatus != collector.Status {
			differences = append(differences, VisibilityDifference{
				Collector: collector.CollectorName,
				Baseline:  baselineStatus,
				Incident:  collector.Status,
			})
		}
	}
	for _, collector := range baseline {
		if _, ok := seen[collector.CollectorName]; ok {
			continue
		}
		differences = append(differences, VisibilityDifference{
			Collector: collector.CollectorName,
			Baseline:  collector.Status,
			Incident:  model.CollectorUnavailable,
		})
	}
	return differences
}

func findingDifference(left, right []Finding) []Finding {
	rightSummaries := findingSummarySet(right)
	var result []Finding
	for _, finding := range left {
		if finding.Severity == "info" {
			continue
		}
		if _, ok := rightSummaries[finding.Summary]; !ok {
			result = append(result, finding)
		}
	}
	return result
}

func sharedFindings(baseline, incident []Finding) []Finding {
	incidentSummaries := findingSummarySet(incident)
	var result []Finding
	for _, finding := range baseline {
		if finding.Severity == "info" {
			continue
		}
		if _, ok := incidentSummaries[finding.Summary]; ok {
			result = append(result, finding)
		}
	}
	return result
}

func findingSummarySet(findings []Finding) map[string]struct{} {
	result := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		result[finding.Summary] = struct{}{}
	}
	return result
}

func compareKeyDeltas(baseline, incident model.Recording, baselineMetrics, incidentMetrics intervalMetrics) []KeyDeltaChange {
	baselineReceiveCPU := receiveCPUDeltaDisplay(baselineMetrics.receive)
	incidentReceiveCPU := receiveCPUDeltaDisplay(incidentMetrics.receive)
	retransmitFlows := retransmitFlowDeltaDisplay(baseline, incident)
	baselineQueues := queueDisplay("baseline", baselineMetrics.queues)
	incidentQueues := queueDisplay("incident", incidentMetrics.queues)
	baselineCounters := counterDisplay(baselineMetrics)
	incidentCounters := counterDisplay(incidentMetrics)
	baselineTCPRTT, baselineTCPRTTOK := highestTCPRTTDisplay(baselineMetrics.rtt)
	incidentTCPRTT, incidentTCPRTTOK := highestTCPRTTDisplay(incidentMetrics.rtt)

	baselineProcess := processDeltaDisplay(baselineMetrics.process)
	incidentProcess := processDeltaDisplay(incidentMetrics.process)
	changes := []KeyDeltaChange{
		{Name: "TCP retransmits", BaselineDisplay: tcpRetransmitDeltaDisplay(baselineMetrics.tcp), IncidentDisplay: tcpRetransmitDeltaDisplay(incidentMetrics.tcp)},
		{Name: "TCP receive queue", BaselineDisplay: baselineQueues.rx, IncidentDisplay: incidentQueues.rx},
		{Name: "TCP transmit queue", BaselineDisplay: baselineQueues.tx, IncidentDisplay: incidentQueues.tx},
		{Name: "top TCP socket queues", BaselineDisplay: baselineQueues.top, IncidentDisplay: incidentQueues.top},
		{Name: "top eBPF retransmit flows", BaselineDisplay: retransmitFlows.baseline, IncidentDisplay: retransmitFlows.incident},
		{Name: "top NET_RX softirq CPU", BaselineDisplay: baselineReceiveCPU.softirq, IncidentDisplay: incidentReceiveCPU.softirq},
		{Name: "top NET_RX CPU busy", BaselineDisplay: baselineReceiveCPU.busy, IncidentDisplay: incidentReceiveCPU.busy},
		{Name: "process runtime", BaselineDisplay: baselineProcess.runtime, IncidentDisplay: incidentProcess.runtime},
		{Name: "process runqueue wait", BaselineDisplay: baselineProcess.wait, IncidentDisplay: incidentProcess.wait},
		{Name: "process timeslices", BaselineDisplay: baselineProcess.timeslices, IncidentDisplay: incidentProcess.timeslices},
		{Name: "qdisc drops", BaselineDisplay: baselineCounters.qdiscDrops, IncidentDisplay: incidentCounters.qdiscDrops},
		{Name: "qdisc overlimits", BaselineDisplay: baselineCounters.qdiscOverlimits, IncidentDisplay: incidentCounters.qdiscOverlimits},
		{Name: "interface drops", BaselineDisplay: baselineCounters.interfaceDrops, IncidentDisplay: incidentCounters.interfaceDrops},
		{Name: "interface errors", BaselineDisplay: baselineCounters.interfaceErrors, IncidentDisplay: incidentCounters.interfaceErrors},
	}

	if baselineTCPRTTOK || incidentTCPRTTOK {
		changes = append(changes, KeyDeltaChange{
			Name:            "highest TCP RTT",
			BaselineDisplay: baselineTCPRTT,
			IncidentDisplay: incidentTCPRTT,
		})
	}

	if baselineMetrics.numa != nil || incidentMetrics.numa != nil {
		changes = append(changes, KeyDeltaChange{
			Name:            "remote NUMA interrupts",
			BaselineDisplay: numaInterruptsDisplay(baselineMetrics.numa),
			IncidentDisplay: numaInterruptsDisplay(incidentMetrics.numa),
		})
	}
	if baselineMetrics.memory != nil || incidentMetrics.memory != nil {
		changes = append(changes, KeyDeltaChange{
			Name:            "remote NUMA page allocations (host-wide)",
			BaselineDisplay: numaMemoryDisplay(baselineMetrics.memory),
			IncidentDisplay: numaMemoryDisplay(incidentMetrics.memory),
		})
	}

	baselineFeatureErrors := ebpfFeatureErrorsDisplay(baseline)
	if hasTCPConnectEvidence(baseline) || hasTCPConnectEvidence(incident) {
		changes = append(changes, KeyDeltaChange{
			Name:            "TCP connect latency",
			BaselineDisplay: tcpConnectDisplay(baseline),
			IncidentDisplay: tcpConnectDisplay(incident),
		})
	}
	incidentFeatureErrors := ebpfFeatureErrorsDisplay(incident)
	if hasTCPConnectClosedEvidence(baseline) || hasTCPConnectClosedEvidence(incident) {
		changes = append(changes, KeyDeltaChange{
			Name:            "TCP connects closed before establishment",
			BaselineDisplay: tcpConnectClosedDisplay(baseline),
			IncidentDisplay: tcpConnectClosedDisplay(incident),
		})
	}
	if hasTCPConnectImmediateEvidence(baseline) || hasTCPConnectImmediateEvidence(incident) {
		changes = append(changes, KeyDeltaChange{
			Name:            "TCP connect immediate errors",
			BaselineDisplay: tcpConnectImmediateDisplay(baseline),
			IncidentDisplay: tcpConnectImmediateDisplay(incident),
		})
	}
	if baselineFeatureErrors != "none" || incidentFeatureErrors != "none" {
		changes = append(changes, KeyDeltaChange{
			Name:            "eBPF feature errors",
			BaselineDisplay: baselineFeatureErrors,
			IncidentDisplay: incidentFeatureErrors,
		})
	}

	return changes
}

type retransmitFlowComparisonDisplay struct {
	baseline string
	incident string
}

type socketDisplay struct{ rx, tx, top string }

func queueDisplay(label string, q *queuePeaks) socketDisplay {
	if q == nil {
		return socketDisplay{"unavailable", "unavailable", "unavailable"}
	}
	return socketDisplay{
		rx:  fmt.Sprintf("%d B, %d sockets non-zero", q.rx.RXQueue, q.rx.NonZeroRXSockets),
		tx:  fmt.Sprintf("%d B, %d sockets non-zero", q.tx.TXQueue, q.tx.NonZeroTXSockets),
		top: tcpSocketQueueSideDisplay(label, *q.combined, 3),
	}
}

func tcpSocketQueueSideDisplay(label string, stats model.TCPSocketStats, limit int) string {
	if limit > len(stats.TopQueues) {
		limit = len(stats.TopQueues)
	}

	parts := make([]string, 0, limit+1)
	for _, queue := range stats.TopQueues[:limit] {
		parts = append(parts, fmt.Sprintf(
			"%s %s:%d -> %s:%d state %s rx=%dB tx=%dB",
			queue.Protocol,
			queue.LocalAddress,
			queue.LocalPort,
			queue.RemoteAddress,
			queue.RemotePort,
			queue.State,
			queue.RXQueue,
			queue.TXQueue,
		))
	}

	display := "none"
	if len(parts) > 0 {
		display = strings.Join(parts, "; ")
	}
	if len(parts) == 0 && (stats.TopQueuesTruncated || stats.SocketQueueCount > 0 || stats.RXQueue > 0 || stats.TXQueue > 0) {
		display = "unavailable"
	}
	if stats.TopQueuesTruncated {
		total := stats.SocketQueueCount
		if total == 0 {
			total = len(stats.TopQueues)
		}
		display += fmt.Sprintf("; %s TCP socket queue list truncated: showing %d of %d sockets with queued bytes", label, len(stats.TopQueues), total)
	}
	return display
}

type retransmitFlowKey struct {
	protocol           string
	sourceAddress      string
	destinationAddress string
	sourcePort         uint16
	destinationPort    uint16
}

func retransmitFlowDeltaDisplay(baseline, incident model.Recording) retransmitFlowComparisonDisplay {
	baselineStats, baselineOK := flowSnapshot(baseline)
	incidentStats, incidentOK := flowSnapshot(incident)

	keys := retransmitFlowComparisonKeys(baselineStats, baselineOK, incidentStats, incidentOK, 3)

	return retransmitFlowComparisonDisplay{
		baseline: retransmitFlowSideDisplay("baseline", baselineStats, baselineOK, keys),
		incident: retransmitFlowSideDisplay("incident", incidentStats, incidentOK, keys),
	}
}

func flowSnapshot(r model.Recording) (*model.EBPFStats, bool) {
	stats, ok := lastEBPFStats(r)
	if !ok || !collectorAvailable(r, "ebpf_tcp_retransmit") {
		return nil, false
	}
	if len(stats.TCPRetransmitFlows) == 0 {
		if !featureAvailable(r, model.EBPFFeatureTCPRetransmitIPv4Flows) || !featureAvailable(r, model.EBPFFeatureTCPRetransmitIPv6Flows) {
			return nil, false
		}
		for _, failure := range stats.FeatureErrors {
			switch failure.Name {
			case model.EBPFFeatureTCPRetransmitEvents, model.EBPFFeatureTCPRetransmitIPv4Flows, model.EBPFFeatureTCPRetransmitIPv6Flows:
				return nil, false
			}
		}
	}
	return stats, true
}

func lastEBPFStats(r model.Recording) (*model.EBPFStats, bool) {
	if len(r.Samples) == 0 {
		return nil, false
	}
	stats := r.Samples[len(r.Samples)-1].EBPF
	if stats == nil {
		return nil, false
	}
	return stats, true
}

func ebpfFeatureErrorsDisplay(r model.Recording) string {
	seen := make(map[model.EBPFFeatureError]bool)
	var errors []model.EBPFFeatureError
	for _, sample := range r.Samples {
		if sample.EBPF == nil {
			continue
		}
		for _, failure := range sample.EBPF.FeatureErrors {
			if !seen[failure] {
				seen[failure] = true
				errors = append(errors, failure)
			}
		}
	}
	sort.Slice(errors, func(i, j int) bool {
		if errors[i].Name != errors[j].Name {
			return errors[i].Name < errors[j].Name
		}
		return errors[i].Error < errors[j].Error
	})

	parts := make([]string, 0, len(errors))
	for _, featureError := range errors {
		if featureError.Name == "" || featureError.Error == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: %s", featureError.Name, featureError.Error))
	}
	if len(parts) == 0 {
		return "none"
	}

	return strings.Join(parts, "; ")
}

func retransmitFlowComparisonKeys(baseline *model.EBPFStats, baselineOK bool, incident *model.EBPFStats, incidentOK bool, limit int) []retransmitFlowKey {
	if limit <= 0 {
		return nil
	}
	incidentFlows := sortedRetransmitFlowsForCompare(incident, incidentOK)
	if len(incidentFlows) > 0 {
		return retransmitFlowKeys(incidentFlows, limit)
	}
	baselineFlows := sortedRetransmitFlowsForCompare(baseline, baselineOK)
	return retransmitFlowKeys(baselineFlows, limit)
}

func sortedRetransmitFlowsForCompare(stats *model.EBPFStats, ok bool) []model.TCPRetransmitFlow {
	if !ok || stats == nil || len(stats.TCPRetransmitFlows) == 0 {
		return nil
	}
	flows := append([]model.TCPRetransmitFlow(nil), stats.TCPRetransmitFlows...)
	sort.Slice(flows, func(i, j int) bool {
		if flows[i].Retransmits != flows[j].Retransmits {
			return flows[i].Retransmits > flows[j].Retransmits
		}
		return retransmitFlowKeyLess(retransmitFlowKeyFromFlow(flows[i]), retransmitFlowKeyFromFlow(flows[j]))
	})
	return flows
}

func retransmitFlowKeys(flows []model.TCPRetransmitFlow, limit int) []retransmitFlowKey {
	if len(flows) < limit {
		limit = len(flows)
	}
	keys := make([]retransmitFlowKey, 0, limit)
	seen := make(map[retransmitFlowKey]struct{}, limit)
	for _, flow := range flows {
		key := retransmitFlowKeyFromFlow(flow)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
		if len(keys) == limit {
			break
		}
	}
	return keys
}

func retransmitFlowSideDisplay(label string, stats *model.EBPFStats, ok bool, keys []retransmitFlowKey) string {
	if !ok || stats == nil {
		return "unavailable"
	}

	counts := retransmitFlowCountByKey(stats.TCPRetransmitFlows)
	var parts []string
	for _, key := range keys {
		count, ok := counts[key]
		if !ok {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s had %d retransmits", formatRetransmitFlowKey(key), count))
	}
	display := "none"
	if len(parts) > 0 {
		display = strings.Join(parts, "; ")
	}
	if len(parts) == 0 && (stats.TCPRetransmitFlowsTruncated || stats.TCPRetransmitFlowsOmittedReason != "" || stats.TCPRetransmitFlowCount > 0) {
		display = "unavailable"
	}
	if stats.TCPRetransmitFlowsTruncated {
		total := stats.TCPRetransmitFlowCount
		if total == 0 {
			total = len(stats.TCPRetransmitFlows)
		}
		display += fmt.Sprintf("; %s eBPF flow list truncated: showing %d of %d observed flow entries", label, len(stats.TCPRetransmitFlows), total)
	}
	if stats.TCPRetransmitFlowsOmittedReason != "" {
		display += fmt.Sprintf("; %s eBPF flow details omitted: %s", label, stats.TCPRetransmitFlowsOmittedReason)
	}
	return display
}

func retransmitFlowCountByKey(flows []model.TCPRetransmitFlow) map[retransmitFlowKey]uint64 {
	counts := make(map[retransmitFlowKey]uint64, len(flows))
	for _, flow := range flows {
		counts[retransmitFlowKeyFromFlow(flow)] += flow.Retransmits
	}
	return counts
}

func retransmitFlowKeyFromFlow(flow model.TCPRetransmitFlow) retransmitFlowKey {
	return retransmitFlowKey{
		protocol:           retransmitFlowProtocolKey(flow),
		sourceAddress:      flow.SourceAddress,
		destinationAddress: flow.DestinationAddress,
		sourcePort:         flow.SourcePort,
		destinationPort:    flow.DestinationPort,
	}
}

func retransmitFlowProtocolKey(flow model.TCPRetransmitFlow) string {
	if flow.Protocol == "" {
		return "tcp4"
	}
	return flow.Protocol
}

func retransmitFlowKeyLess(left, right retransmitFlowKey) bool {
	if left.protocol != right.protocol {
		return left.protocol < right.protocol
	}
	if left.sourceAddress != right.sourceAddress {
		return left.sourceAddress < right.sourceAddress
	}
	if left.sourcePort != right.sourcePort {
		return left.sourcePort < right.sourcePort
	}
	if left.destinationAddress != right.destinationAddress {
		return left.destinationAddress < right.destinationAddress
	}
	return left.destinationPort < right.destinationPort
}

func formatRetransmitFlowKey(key retransmitFlowKey) string {
	prefix := ""
	switch key.protocol {
	case "", "tcp4":
	case "tcp6":
		prefix = "IPv6 "
	default:
		prefix = key.protocol + " "
	}
	return fmt.Sprintf("%s%s -> %s", prefix, formatEndpoint(key.sourceAddress, key.sourcePort), formatEndpoint(key.destinationAddress, key.destinationPort))
}

type receiveCPUDisplay struct {
	softirq string
	busy    string
}

func receiveCPUDeltaDisplay(rx *receiveCPU) receiveCPUDisplay {
	result := receiveCPUDisplay{softirq: "unavailable", busy: "unavailable"}
	if rx == nil {
		return result
	}
	result.softirq = fmt.Sprintf("CPU%d %.1f%% of %d", rx.cpu, rx.share*100, rx.total)
	if rx.busy.total > 0 {
		result.busy = fmt.Sprintf("CPU%d %.1f%%", rx.cpu, float64(rx.busy.busy)/float64(rx.busy.total)*100)
	}
	return result
}

func tcpRetransmitDeltaDisplay(tcp *tcpDelta) string {
	if tcp == nil {
		return "unavailable"
	}
	if tcp.outbound == 0 {
		return fmt.Sprintf("%d/0 outbound segments (rate unavailable)", tcp.retransmits)
	}
	return fmt.Sprintf("%d/%d outbound segments (%.2f%%)", tcp.retransmits, tcp.outbound, float64(tcp.retransmits)/float64(tcp.outbound)*100)
}

type counterValues struct {
	qdiscDrops, qdiscOverlimits, interfaceDrops, interfaceErrors string
}

func counterDisplay(m intervalMetrics) counterValues {
	result := counterValues{"unavailable", "unavailable", "unavailable", "unavailable"}
	if m.iface != nil {
		result.interfaceDrops = fmt.Sprint(m.iface.drops)
		result.interfaceErrors = fmt.Sprint(m.iface.errors)
	}
	if len(m.qdiscs) > 0 {
		result.qdiscDrops = fmt.Sprint(qdiscTotal(m.qdiscs, func(d qdiscDelta) uint64 { return d.drops }))
		result.qdiscOverlimits = fmt.Sprint(qdiscTotal(m.qdiscs, func(d qdiscDelta) uint64 { return d.overlimits }))
	}
	return result
}

func highestTCPRTTDisplay(top *model.TCPInfoSocket) (string, bool) {
	if top == nil {
		return "unavailable", false
	}
	if top.RTTMillis < 0.05 {
		return "<0.1 ms", true
	}
	return fmt.Sprintf("%.1f ms", top.RTTMillis), true
}

type processDisplay struct {
	runtime, wait, timeslices string
}

func processDeltaDisplay(stats *model.ProcessStats) processDisplay {
	if stats == nil {
		return processDisplay{"unavailable", "unavailable", "unavailable"}
	}
	return processDisplay{
		runtime:    fmt.Sprintf("%d ns", stats.RuntimeNanos),
		wait:       fmt.Sprintf("%d ns", stats.RunqueueWaitNanos),
		timeslices: fmt.Sprintf("%d", stats.Timeslices),
	}
}
