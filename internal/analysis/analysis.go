package analysis

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/eraycep/netdiag/internal/model"
)

type Finding struct {
	Severity   string
	Confidence string
	Summary    string
	Evidence   []string
	NextStep   string
}

func Analyze(r model.Recording) ([]Finding, error) {
	findings, _, err := analyzeRecording(r)
	return findings, err
}

func analyzeRecording(r model.Recording) ([]Finding, intervalMetrics, error) {
	if r.Version < 1 || r.Version > model.FormatVersion {
		return nil, intervalMetrics{}, fmt.Errorf("unsupported recording version %d", r.Version)
	}
	if len(r.Samples) < 2 {
		return nil, intervalMetrics{}, fmt.Errorf("recording needs at least two samples")
	}
	first, last := r.Samples[0], r.Samples[len(r.Samples)-1]
	seconds, err := recordingDurationSeconds(r)
	if err != nil {
		return nil, intervalMetrics{}, err
	}
	var findings []Finding
	metrics := measureInterval(r)
	resets := metrics.resets
	if len(resets.evidence) > 0 {
		findings = append(findings, Finding{
			Severity:   "warning",
			Confidence: "confirmed",
			Summary:    "One or more cumulative counters reset during the capture",
			Evidence:   resets.evidence,
			NextStep:   "Check for a host reboot, interface reset, or collector restart, then analyze each uninterrupted interval separately.",
		})
	}
	if tcp := metrics.tcp; tcp != nil && tcp.outbound > 0 {
		out, retrans := tcp.outbound, tcp.retransmits
		ratio := float64(retrans) / float64(out)
		if ratio >= 0.01 {
			evidence := []string{fmt.Sprintf("%d retransmitted of %d outbound TCP segments (%.2f%%)", retrans, out, ratio*100)}
			if !resets.ebpf && first.EBPF != nil && last.EBPF != nil {
				if metrics.events != nil {
					evidence = append(evidence, fmt.Sprintf("eBPF observed %d tcp_retransmit_skb tracepoint events", *metrics.events))
				}
				evidence = append(evidence, tcpRetransmitFlowEvidence(last.EBPF)...)
				evidence = append(evidence, ebpfFeatureErrorEvidence(last.EBPF)...)
			}
			evidence = append(evidence, ebpfFeatureVisibilityEvidence(r, model.EBPFFeatureTCPRetransmitEvents)...)
			evidence = append(evidence, ebpfFeatureVisibilityEvidence(r, model.EBPFFeatureTCPRetransmitIPv4Flows)...)
			evidence = append(evidence, ebpfFeatureVisibilityEvidence(r, model.EBPFFeatureTCPRetransmitIPv6Flows)...)
			findings = append(findings, Finding{
				Severity: "warning", Confidence: "strong correlation",
				Summary:  "TCP retransmissions were elevated during the capture",
				Evidence: evidence,
				NextStep: "Check packet loss, ECN/congestion signals, peer health, and interface error counters.",
			})
		}
	}
	if iface := metrics.iface; iface != nil {
		drops, errors := iface.drops, iface.errors
		if drops > 0 || errors > 0 {
			findings = append(findings, Finding{
				Severity: "warning", Confidence: "confirmed",
				Summary:  "The selected interface recorded packet drops or errors",
				Evidence: []string{fmt.Sprintf("%d drops and %d errors over %.1f seconds", drops, errors, seconds)},
				NextStep: "Inspect per-queue ethtool counters and qdisc statistics; host counters do not identify the dropping layer.",
			})
		}
	}
	if queues := metrics.queues; queues != nil {
		if finding, ok := analyzeTCPSocketQueues(queues.first, queues.rx); ok {
			findings = append(findings, finding)
		}
		if finding, ok := analyzeTCPTransmitSocketQueues(queues.first, queues.tx); ok {
			findings = append(findings, finding)
		}
	}
	if finding, ok := analyzeTCPInfoRTT(metrics.rtt); ok {
		findings = append(findings, finding)
	}
	if finding, ok := analyzeTCPConnectLatency(r); ok {
		findings = append(findings, finding)
	}
	if finding, ok := analyzeTCPConnectClosed(r, seconds); ok {
		findings = append(findings, finding)
	}
	if finding, ok := analyzeTCPConnectImmediate(r, seconds); ok {
		findings = append(findings, finding)
	}
	if finding, ok := analyzeProcessSchedstat(metrics.process); ok {
		findings = append(findings, finding)
	}
	if finding, ok := analyzeQdiscDrops(metrics.qdiscs); ok {
		findings = append(findings, finding)
	}
	if finding, ok := analyzeReceiveCPUConcentration(metrics.receive, first, last); ok {
		finding.Evidence = append(finding.Evidence, numaCPUEvidence(r, metrics.receive.cpu)...)
		findings = append(findings, finding)
	}
	if len(findings) == 0 {
		findings = append(findings, Finding{
			Severity: "info", Confidence: "unknown",
			Summary:  "No network anomaly was detected with the enabled collectors",
			Evidence: []string{fmt.Sprintf("analyzed %d samples across %.1f seconds", len(r.Samples), seconds)},
			NextStep: "Enable additional collectors or use workload-specific instrumentation before excluding kernel or application latency.",
		})
	}
	if finding, ok := analyzeNUMAInterrupts(metrics.numa, r.Interface); ok {
		finding.Evidence = append(finding.Evidence, numaMemoryEvidence(metrics.memory)...)
		findings = append(findings, finding)
	}
	return findings, metrics, nil
}

func tcpRetransmitFlowEvidence(stats *model.EBPFStats) []string {
	if stats == nil {
		return nil
	}

	limit := len(stats.TCPRetransmitFlows)
	if limit > 3 {
		limit = 3
	}
	evidence := make([]string, 0, limit+2)
	for _, flow := range stats.TCPRetransmitFlows[:limit] {
		evidence = append(evidence, fmt.Sprintf(
			"Top retransmitting %s flow: %s -> %s had %d retransmits",
			retransmitFlowProtocolDisplay(flow),
			formatEndpoint(flow.SourceAddress, flow.SourcePort),
			formatEndpoint(flow.DestinationAddress, flow.DestinationPort),
			flow.Retransmits,
		))
	}
	if stats.TCPRetransmitFlowsTruncated {
		evidence = append(evidence, fmt.Sprintf(
			"eBPF flow list truncated: showing %d of %d observed flow entries",
			len(stats.TCPRetransmitFlows),
			stats.TCPRetransmitFlowCount,
		))
	}
	if stats.TCPRetransmitFlowsOmittedReason != "" {
		evidence = append(evidence, fmt.Sprintf("eBPF flow details omitted: %s", stats.TCPRetransmitFlowsOmittedReason))
	}
	return evidence
}

func retransmitFlowProtocolDisplay(flow model.TCPRetransmitFlow) string {
	switch flow.Protocol {
	case "", "tcp4":
		return "IPv4"
	case "tcp6":
		return "IPv6"
	default:
		return flow.Protocol
	}
}

func formatEndpoint(address string, port uint16) string {
	return net.JoinHostPort(address, strconv.Itoa(int(port)))
}

func ebpfFeatureErrorEvidence(stats *model.EBPFStats) []string {
	if stats == nil || len(stats.FeatureErrors) == 0 {
		return nil
	}
	evidence := make([]string, 0, len(stats.FeatureErrors))
	for _, featureError := range stats.FeatureErrors {
		if featureError.Name == "" || featureError.Error == "" {
			continue
		}
		evidence = append(evidence, fmt.Sprintf("eBPF %s sample error: %s", featureError.Name, featureError.Error))
	}
	return evidence
}

func analyzeTCPSocketQueues(first, peak *model.TCPSocketStats) (Finding, bool) {
	if peak.RXQueue <= first.RXQueue {
		return Finding{}, false
	}
	rxGrowth := peak.RXQueue - first.RXQueue
	if rxGrowth < minTCPSocketQueueGrowth || peak.NonZeroRXSockets == 0 {
		return Finding{}, false
	}

	evidence := []string{
		fmt.Sprintf("TCP receive queues increased by %d bytes", rxGrowth),
		fmt.Sprintf("%d sockets had non-zero receive queues at peak", peak.NonZeroRXSockets),
	}
	if peak.MaxRXQueue > 0 {
		evidence = append(evidence, fmt.Sprintf("largest observed receive queue was %d bytes", peak.MaxRXQueue))
	}
	evidence = append(evidence, tcpSocketQueueEvidence(*peak, "rx")...)

	return Finding{
		Severity:   "warning",
		Confidence: "possible",
		Summary:    "TCP socket receive queues grew during the capture",
		Evidence:   evidence,
		NextStep:   "Check whether the application or peer was slow to read from established sockets.",
	}, true
}

func analyzeTCPTransmitSocketQueues(first, peak *model.TCPSocketStats) (Finding, bool) {
	if peak.TXQueue <= first.TXQueue {
		return Finding{}, false
	}
	txGrowth := peak.TXQueue - first.TXQueue
	if txGrowth < minTCPSocketQueueGrowth || peak.NonZeroTXSockets == 0 {
		return Finding{}, false
	}

	evidence := []string{
		fmt.Sprintf("TCP transmit queues increased by %d bytes", txGrowth),
		fmt.Sprintf("%d sockets had non-zero transmit queues at peak", peak.NonZeroTXSockets),
	}
	if peak.MaxTXQueue > 0 {
		evidence = append(evidence, fmt.Sprintf("largest observed transmit queue was %d bytes", peak.MaxTXQueue))
	}
	evidence = append(evidence, tcpSocketQueueEvidence(*peak, "tx")...)

	return Finding{
		Severity:   "warning",
		Confidence: "possible",
		Summary:    "TCP socket transmit queues grew during the capture",
		Evidence:   evidence,
		NextStep:   "Check whether the peer, network path, or send buffer backpressure prevented data from draining.",
	}, true
}

func analyzeTCPInfoRTT(top *model.TCPInfoSocket) (Finding, bool) {
	if top == nil || top.RTTMillis < highTCPRTTMillis {
		return Finding{}, false
	}

	evidence := []string{
		fmt.Sprintf("highest observed TCP RTT was %.1f ms", top.RTTMillis),
		fmt.Sprintf(
			"Top TCP RTT socket: %s %s:%d -> %s:%d state %s had %.1f ms RTT",
			top.Protocol,
			top.LocalAddress,
			top.LocalPort,
			top.RemoteAddress,
			top.RemotePort,
			top.State,
			top.RTTMillis,
		),
	}
	if top.CongestionWnd > 0 {
		evidence = append(evidence, fmt.Sprintf("congestion window was %d segments", top.CongestionWnd))
	}
	if top.Retransmission != "" {
		evidence = append(evidence, fmt.Sprintf("ss reported retransmission metadata: %s", top.Retransmission))
	}

	return Finding{
		Severity:   "warning",
		Confidence: "possible",
		Summary:    "TCP RTT was elevated during the capture",
		Evidence:   evidence,
		NextStep:   "Check packet loss, congestion window, retransmissions, peer health, and whether the path is congested.",
	}, true
}

func tcpSocketQueueEvidence(stats model.TCPSocketStats, queue string) []string {
	if len(stats.TopQueues) == 0 {
		return nil
	}

	limit := len(stats.TopQueues)
	if limit > 3 {
		limit = 3
	}
	evidence := make([]string, 0, limit+1)
	for _, socket := range stats.TopQueues[:limit] {
		queueValue := socket.RXQueue
		queueName := "receive"
		if queue == "tx" {
			queueValue = socket.TXQueue
			queueName = "transmit"
		}
		if queueValue == 0 {
			continue
		}
		evidence = append(evidence, fmt.Sprintf(
			"Top TCP socket %s queue: %s %s:%d -> %s:%d state %s had %d bytes queued",
			queueName,
			socket.Protocol,
			socket.LocalAddress,
			socket.LocalPort,
			socket.RemoteAddress,
			socket.RemotePort,
			socket.State,
			queueValue,
		))
	}
	if stats.TopQueuesTruncated {
		evidence = append(evidence, fmt.Sprintf("TCP socket queue list truncated: showing %d of %d sockets with queued bytes", len(stats.TopQueues), stats.SocketQueueCount))
	}
	return evidence
}

func processCountersDecreased(prev, curr *model.ProcessStats) bool {
	return curr.RuntimeNanos < prev.RuntimeNanos ||
		curr.RunqueueWaitNanos < prev.RunqueueWaitNanos ||
		curr.Timeslices < prev.Timeslices
}

func processDelta(samples []model.Sample) (model.ProcessStats, bool) {
	if len(samples) < 2 || samples[0].Process == nil {
		return model.ProcessStats{}, false
	}
	first := samples[0].Process
	prev := first
	for i := 1; i < len(samples); i++ {
		curr := samples[i].Process
		if curr == nil || curr.PID != first.PID || processCountersDecreased(prev, curr) {
			return model.ProcessStats{}, false
		}
		prev = curr
	}
	return model.ProcessStats{
		PID:               first.PID,
		RuntimeNanos:      prev.RuntimeNanos - first.RuntimeNanos,
		RunqueueWaitNanos: prev.RunqueueWaitNanos - first.RunqueueWaitNanos,
		Timeslices:        prev.Timeslices - first.Timeslices,
	}, true
}

func analyzeProcessSchedstat(stats *model.ProcessStats) (Finding, bool) {
	if stats == nil {
		return Finding{}, false
	}
	waitDelta := stats.RunqueueWaitNanos
	runtimeDelta := stats.RuntimeNanos
	timeslicesDelta := stats.Timeslices
	if waitDelta < minProcessRunqueueWaitGrowth || timeslicesDelta == 0 {
		return Finding{}, false
	}

	return Finding{
		Severity:   "warning",
		Confidence: "possible",
		Summary:    "Selected process accumulated runqueue wait time",
		Evidence: []string{
			fmt.Sprintf("process %d runqueue wait increased by %.1f ms", stats.PID, nanosToMillis(waitDelta)),
			fmt.Sprintf("process %d ran for %.1f ms across %d timeslices", stats.PID, nanosToMillis(runtimeDelta), timeslicesDelta),
		},
		NextStep: "Check CPU saturation, scheduler pressure, and whether this process shares CPUs with softirq or IRQ handling.",
	}, true
}

func ebpfFeatureVisibilityEvidence(r model.Recording, name string) []string {
	feature, ok := findEBPFFeature(r, name)
	if !ok {
		return nil
	}
	switch feature.Status {
	case model.CollectorDisabled:
		return []string{fmt.Sprintf("eBPF %s disabled", name)}
	case model.CollectorUnavailable:
		if feature.Reason != "" {
			return []string{fmt.Sprintf("eBPF %s unavailable: %s", name, feature.Reason)}
		}
		return []string{fmt.Sprintf("eBPF %s unavailable", name)}
	default:
		return nil
	}
}

func analyzeQdiscDrops(deltas []qdiscDelta) (Finding, bool) {
	var evidence []string
	for _, d := range deltas {
		if d.drops > 0 || d.overlimits > 0 {
			evidence = append(evidence, fmt.Sprintf(
				"qdisc %s on %s recorded %d drops and %d overlimits",
				d.current.Kind,
				d.current.Interface,
				d.drops,
				d.overlimits,
			))
		}
	}
	if len(evidence) == 0 {
		return Finding{}, false
	}
	if finalBacklogPackets := qdiscTotal(deltas, func(d qdiscDelta) uint64 { return d.current.BacklogPackets }); finalBacklogPackets > 0 {
		evidence = append(evidence, fmt.Sprintf("qdisc backlog ended at %d packets", finalBacklogPackets))
	}

	return Finding{
		Severity:   "warning",
		Confidence: "confirmed",
		Summary:    "The selected interface qdisc recorded drops or overlimits",
		Evidence:   evidence,
		NextStep:   "Inspect qdisc configuration, traffic shaping, queue limits, and whether retransmissions align with qdisc drops.",
	}, true
}

type qdiscDelta struct {
	current    model.QdiscLineStats
	drops      uint64
	overlimits uint64
}

func qdiscDeltas(first, last model.QdiscStats) ([]qdiscDelta, bool) {
	if len(first.Qdiscs) == 0 || len(last.Qdiscs) == 0 {
		return nil, false
	}
	firstByKey := make(map[string]model.QdiscLineStats, len(first.Qdiscs))
	for _, qdisc := range first.Qdiscs {
		key := qdiscKey(qdisc)
		if _, exists := firstByKey[key]; exists {
			return nil, false
		}
		firstByKey[key] = qdisc
	}
	if len(firstByKey) != len(last.Qdiscs) {
		return nil, false
	}

	deltas := make([]qdiscDelta, 0, len(last.Qdiscs))
	for _, current := range last.Qdiscs {
		key := qdiscKey(current)
		previous, ok := firstByKey[key]
		delete(firstByKey, key)
		if !ok || qdiscCounterDecreased(previous, current) {
			return nil, false
		}
		deltas = append(deltas, qdiscDelta{
			current:    current,
			drops:      current.Drops - previous.Drops,
			overlimits: current.Overlimits - previous.Overlimits,
		})
	}
	return deltas, true
}

// qdiscTotal sums a counter over a qdisc hierarchy. The kernel usually counts
// a child's drops in its parents too (mq reports the sum of its queues), so
// each subtree contributes the larger of its own value and its children's.
func qdiscTotal(deltas []qdiscDelta, value func(qdiscDelta) uint64) uint64 {
	children := make(map[int][]int)
	var roots []int
	for i := range deltas {
		if parent, ok := qdiscParent(deltas, i); ok {
			children[parent] = append(children[parent], i)
		} else {
			roots = append(roots, i)
		}
	}
	var subtree func(int) uint64
	subtree = func(i int) uint64 {
		var sum uint64
		for _, child := range children[i] {
			sum += subtree(child)
		}
		return max(sum, value(deltas[i]))
	}
	var total uint64
	for _, root := range roots {
		total += subtree(root)
	}
	return total
}

func qdiscParent(deltas []qdiscDelta, child int) (int, bool) {
	c := deltas[child].current
	major, _, ok := strings.Cut(c.Parent, ":")
	if !ok {
		return 0, false
	}
	for i := range deltas {
		q := deltas[i].current
		if i == child || q.Interface != c.Interface {
			continue
		}
		// The default mq root has handle 0:, and tc prints its children as
		// "parent :1". Those children also have handle 0:, so match the root.
		if major == "" && q.Parent == "root" || major != "" && q.Handle == major {
			return i, true
		}
	}
	return 0, false
}

func qdiscKey(qdisc model.QdiscLineStats) string {
	return qdisc.Interface + "\x00" + qdisc.Kind + "\x00" + qdisc.Handle + "\x00" + qdisc.Parent
}

const (
	minNetRXSoftIRQDelta          = uint64(1000)
	minTCPSocketQueueGrowth       = uint64(64 * 1024)
	minProcessRunqueueWaitGrowth  = uint64(10 * time.Millisecond)
	highTCPRTTMillis              = 100.0
	receiveConcentrationThreshold = 0.80
	cpuBusyThreshold              = 0.70
)

func nanosToMillis(nanos uint64) float64 {
	return float64(nanos) / float64(time.Millisecond)
}

func analyzeReceiveCPUConcentration(rx *receiveCPU, first, last model.Sample) (Finding, bool) {
	if rx == nil || rx.total < minNetRXSoftIRQDelta || rx.share < receiveConcentrationThreshold || rx.busy.total == 0 {
		return Finding{}, false
	}
	topCPU, share, busy := rx.cpu, rx.share, rx.busy
	busyRatio := float64(busy.busy) / float64(busy.total)
	if busyRatio < cpuBusyThreshold {
		return Finding{}, false
	}

	evidence := []string{
		fmt.Sprintf("CPU%d handled %.1f%% of NET_RX softirq work", topCPU, share*100),
		fmt.Sprintf("CPU%d was %.1f%% busy during the capture", topCPU, busyRatio*100),
	}
	if irqDelta := irqCountDeltaForCPU(first.IRQ, last.IRQ, topCPU); irqDelta > 0 {
		evidence = append(evidence, fmt.Sprintf("IRQ counts also increased on CPU%d by %d", topCPU, irqDelta))
	}

	return Finding{
		Severity:   "warning",
		Confidence: "strong correlation",
		Summary:    "Network receive processing was concentrated on a busy CPU",
		Evidence:   evidence,
		NextStep:   "Check RSS/IRQ affinity and whether application workers or CPU-intensive tasks share the same CPU.",
	}, true
}

func softIRQNetRXDeltas(first, last model.SoftIRQStats) (map[int]uint64, uint64, bool) {
	if len(first.CPUs) == 0 || len(last.CPUs) == 0 {
		return nil, 0, false
	}
	firstByCPU := make(map[int]model.SoftIRQCPUStats, len(first.CPUs))
	for _, cpu := range first.CPUs {
		if _, exists := firstByCPU[cpu.CPU]; exists {
			return nil, 0, false
		}
		firstByCPU[cpu.CPU] = cpu
	}
	if len(firstByCPU) != len(last.CPUs) {
		return nil, 0, false
	}

	deltas := make(map[int]uint64, len(last.CPUs))
	var total uint64
	for _, current := range last.CPUs {
		previous, ok := firstByCPU[current.CPU]
		delete(firstByCPU, current.CPU)
		if !ok || current.NetRX < previous.NetRX {
			return nil, 0, false
		}
		d := current.NetRX - previous.NetRX
		deltas[current.CPU] = d
		total += d
	}
	return deltas, total, true
}

type cpuBusyDelta struct {
	busy  uint64
	total uint64
}

func cpuBusyDeltas(first, last model.CPUStats) (map[int]cpuBusyDelta, bool) {
	if len(first.CPUs) == 0 || len(last.CPUs) == 0 {
		return nil, false
	}
	firstByCPU := make(map[int]model.CPUTimeStats, len(first.CPUs))
	for _, cpu := range first.CPUs {
		if _, exists := firstByCPU[cpu.CPU]; exists {
			return nil, false
		}
		firstByCPU[cpu.CPU] = cpu
	}
	if len(firstByCPU) != len(last.CPUs) {
		return nil, false
	}

	deltas := make(map[int]cpuBusyDelta, len(last.CPUs))
	for _, current := range last.CPUs {
		previous, ok := firstByCPU[current.CPU]
		delete(firstByCPU, current.CPU)
		if !ok {
			return nil, false
		}
		total, idle, iowait, ok := cpuTimeDeltas(previous, current)
		if !ok || total < idle+iowait {
			return nil, false
		}
		deltas[current.CPU] = cpuBusyDelta{
			busy:  total - idle - iowait,
			total: total,
		}
	}
	return deltas, true
}

func cpuTimeDeltas(previous, current model.CPUTimeStats) (total, idle, iowait uint64, ok bool) {
	fields := []struct {
		previous uint64
		current  uint64
	}{
		{previous.User, current.User},
		{previous.Nice, current.Nice},
		{previous.System, current.System},
		{previous.Idle, current.Idle},
		{previous.IOWait, current.IOWait},
		{previous.IRQ, current.IRQ},
		{previous.SoftIRQ, current.SoftIRQ},
		{previous.Steal, current.Steal},
	}
	for i, field := range fields {
		if field.current < field.previous {
			return 0, 0, 0, false
		}
		d := field.current - field.previous
		total += d
		switch i {
		case 3:
			idle = d
		case 4:
			iowait = d
		}
	}
	return total, idle, iowait, true
}

func largestCPUDelta(deltas map[int]uint64) (int, uint64, bool) {
	var topCPU int
	var topDelta uint64
	var found bool
	for cpu, d := range deltas {
		if !found || d > topDelta || (d == topDelta && cpu < topCPU) {
			topCPU = cpu
			topDelta = d
			found = true
		}
	}
	return topCPU, topDelta, found
}

func irqCountDeltaForCPU(first, last model.IRQStats, cpu int) uint64 {
	if len(first.IRQs) == 0 || len(last.IRQs) == 0 {
		return 0
	}
	firstByIRQ := make(map[string]model.IRQLineStats, len(first.IRQs))
	for _, irq := range first.IRQs {
		firstByIRQ[irq.IRQ] = irq
	}

	var total uint64
	for _, current := range last.IRQs {
		previous, ok := firstByIRQ[current.IRQ]
		if !ok {
			continue
		}
		currentIndex, ok := indexCPU(current.CPUs, cpu)
		if !ok || currentIndex >= len(current.Counts) {
			continue
		}
		previousIndex, ok := indexCPU(previous.CPUs, cpu)
		if !ok || previousIndex >= len(previous.Counts) {
			continue
		}
		total += delta(current.Counts[currentIndex], previous.Counts[previousIndex])
	}
	return total
}

func indexCPU(cpus []int, cpu int) (int, bool) {
	for i, candidate := range cpus {
		if candidate == cpu {
			return i, true
		}
	}
	return 0, false
}

func Render(findings []Finding) string {
	var b strings.Builder
	for i, f := range findings {
		fmt.Fprintf(&b, "Finding %d: %s\nConfidence: %s\nSeverity: %s\n", i+1, f.Summary, f.Confidence, f.Severity)
		for _, evidence := range f.Evidence {
			fmt.Fprintf(&b, "Evidence: %s\n", evidence)
		}
		fmt.Fprintf(&b, "Next step: %s\n", f.NextStep)
		if i != len(findings)-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func delta(new, old uint64) uint64 {
	if new < old {
		return 0
	}
	return new - old
}

type counterResetState struct {
	tcp      bool
	softirq  bool
	iface    bool
	ebpf     bool
	qdisc    bool
	evidence []string
}

func detectCounterResets(samples []model.Sample, useElapsed bool) counterResetState {
	var result counterResetState
	for i := 1; i < len(samples); i++ {
		previous, current := samples[i-1], samples[i]
		start, end := previous.Timestamp.Format(time.RFC3339Nano), current.Timestamp.Format(time.RFC3339Nano)
		if useElapsed {
			start = "elapsed " + time.Duration(previous.ElapsedNanos).String()
			end = "elapsed " + time.Duration(current.ElapsedNanos).String()
		}
		record := func(group string, reset bool) {
			if reset {
				result.evidence = append(result.evidence, fmt.Sprintf("%s counter decreased between %s and %s", group, start, end))
			}
		}

		if previous.TCP != nil && current.TCP != nil {
			tcpReset := decreased(current.TCP.InSegments, previous.TCP.InSegments) ||
				decreased(current.TCP.OutSegments, previous.TCP.OutSegments) ||
				decreased(current.TCP.Retransmits, previous.TCP.Retransmits) ||
				decreased(current.TCP.InErrors, previous.TCP.InErrors)
			result.tcp = result.tcp || tcpReset
			record("TCP", tcpReset)
		}

		softirqReset, softirqEvidence := softIRQCounterResetEvidence(previous.SoftIRQ, current.SoftIRQ, start, end)
		result.softirq = result.softirq || softirqReset
		result.evidence = append(result.evidence, softirqEvidence...)

		if prev, curr := previous.Process, current.Process; prev != nil && curr != nil && prev.PID == curr.PID {
			record("process schedstat", processCountersDecreased(prev, curr))
		}

		if previous.Interface != nil && current.Interface != nil {
			interfaceReset := decreased(current.Interface.RXPackets, previous.Interface.RXPackets) ||
				decreased(current.Interface.TXPackets, previous.Interface.TXPackets) ||
				decreased(current.Interface.RXBytes, previous.Interface.RXBytes) ||
				decreased(current.Interface.TXBytes, previous.Interface.TXBytes) ||
				decreased(current.Interface.RXDropped, previous.Interface.RXDropped) ||
				decreased(current.Interface.TXDropped, previous.Interface.TXDropped) ||
				decreased(current.Interface.RXErrors, previous.Interface.RXErrors) ||
				decreased(current.Interface.TXErrors, previous.Interface.TXErrors)
			result.iface = result.iface || interfaceReset
			record("interface", interfaceReset)
		}

		if retransmitEventsAvailable(previous.EBPF) && retransmitEventsAvailable(current.EBPF) {
			ebpfReset := decreased(current.EBPF.TCPRetransmitEvents, previous.EBPF.TCPRetransmitEvents)
			result.ebpf = result.ebpf || ebpfReset
			record("eBPF TCP retransmit", ebpfReset)
		}
		previousConnect, previousOK := connectBuckets(previous)
		currentConnect, currentOK := connectBuckets(current)
		if previousOK && currentOK {
			reset := false
			for bucket := range currentConnect {
				reset = reset || currentConnect[bucket] < previousConnect[bucket]
			}
			record("eBPF TCP connect latency", reset)
		}

		qdiscReset, qdiscEvidence := qdiscCounterResetEvidence(previous.Qdisc, current.Qdisc, start, end)
		previousClosed, previousClosedOK := connectClosedCount(previous)
		currentClosed, currentClosedOK := connectClosedCount(current)
		if previousClosedOK && currentClosedOK {
			record("eBPF TCP closed-before-establishment", currentClosed < previousClosed)
		}
		result.qdisc = result.qdisc || qdiscReset
		previousImmediate, previousImmediateOK := connectImmediateCount(previous)
		currentImmediate, currentImmediateOK := connectImmediateCount(current)
		if previousImmediateOK && currentImmediateOK {
			record("eBPF TCP immediate-error", currentImmediate < previousImmediate)
		}
		result.evidence = append(result.evidence, qdiscEvidence...)
	}
	return result
}

func qdiscCounterResetEvidence(previous, current model.QdiscStats, start, end string) (bool, []string) {
	if len(previous.Qdiscs) == 0 || len(current.Qdiscs) == 0 {
		return false, nil
	}
	previousByKey := make(map[string]model.QdiscLineStats, len(previous.Qdiscs))
	for _, qdisc := range previous.Qdiscs {
		key := qdiscKey(qdisc)
		if _, exists := previousByKey[key]; exists {
			return false, nil
		}
		previousByKey[key] = qdisc
	}
	if len(previousByKey) != len(current.Qdiscs) {
		return false, nil
	}

	var evidence []string
	for _, currentQdisc := range current.Qdiscs {
		previousQdisc, ok := previousByKey[qdiscKey(currentQdisc)]
		if !ok {
			return false, nil
		}
		if qdiscCounterDecreased(previousQdisc, currentQdisc) {
			evidence = append(evidence, fmt.Sprintf(
				"qdisc %s on %s counter decreased between %s and %s",
				currentQdisc.Kind,
				currentQdisc.Interface,
				start,
				end,
			))
		}
	}
	return len(evidence) > 0, evidence
}

func qdiscCounterDecreased(previous, current model.QdiscLineStats) bool {
	return decreased(current.Bytes, previous.Bytes) ||
		decreased(current.Packets, previous.Packets) ||
		decreased(current.Drops, previous.Drops) ||
		decreased(current.Overlimits, previous.Overlimits) ||
		decreased(current.Requeues, previous.Requeues)
}

func softIRQCounterResetEvidence(previous, current model.SoftIRQStats, start, end string) (bool, []string) {
	if len(previous.CPUs) > 0 && len(current.CPUs) > 0 {
		previousByCPU := make(map[int]model.SoftIRQCPUStats, len(previous.CPUs))
		for _, cpu := range previous.CPUs {
			previousByCPU[cpu.CPU] = cpu
		}
		if len(previousByCPU) != len(previous.CPUs) || len(previousByCPU) != len(current.CPUs) {
			return false, nil
		}

		var evidence []string
		for _, currentCPU := range current.CPUs {
			previousCPU, ok := previousByCPU[currentCPU.CPU]
			if !ok {
				return false, nil
			}
			if decreased(currentCPU.NetRX, previousCPU.NetRX) || decreased(currentCPU.NetTX, previousCPU.NetTX) {
				evidence = append(evidence, fmt.Sprintf("softirq CPU%d counter decreased between %s and %s", currentCPU.CPU, start, end))
			}
		}
		return len(evidence) > 0, evidence
	}

	reset := decreased(current.NetRX, previous.NetRX) ||
		decreased(current.NetTX, previous.NetTX)
	if reset {
		return true, []string{fmt.Sprintf("softirq counter decreased between %s and %s", start, end)}
	}
	return false, nil
}

func recordingDurationSeconds(r model.Recording) (float64, error) {
	if r.Version >= 3 {
		if r.Samples[0].ElapsedNanos < 0 {
			return 0, fmt.Errorf("recording has an invalid elapsed time range")
		}
		for i := 1; i < len(r.Samples); i++ {
			if r.Samples[i].ElapsedNanos <= r.Samples[i-1].ElapsedNanos {
				return 0, fmt.Errorf("recording has a non-increasing elapsed time at sample %d", i)
			}
		}
		nanos := r.Samples[len(r.Samples)-1].ElapsedNanos - r.Samples[0].ElapsedNanos
		return float64(nanos) / float64(time.Second), nil
	}

	seconds := r.Samples[len(r.Samples)-1].Timestamp.Sub(r.Samples[0].Timestamp).Seconds()
	if seconds <= 0 {
		return 0, fmt.Errorf("recording has an invalid time range")
	}
	return seconds, nil
}

func decreased(current, previous uint64) bool {
	return current < previous
}

func findEBPFFeature(r model.Recording, featureName string) (model.EBPFFeatureStatus, bool) {
	for _, feature := range r.EBPFFeatures {
		if feature.Name == featureName {
			return feature, true
		}
	}

	return model.EBPFFeatureStatus{}, false
}
