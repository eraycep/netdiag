package analysis

import "github.com/eraycep/netdiag/internal/model"

// Interval counters need continuous coverage. A missing observation can hide
// a reset even when the last counter is greater than the first.
type intervalMetrics struct {
	resets  counterResetState
	tcp     *tcpDelta
	iface   *interfaceDelta
	qdiscs  []qdiscDelta
	receive *receiveCPU
	queues  *queuePeaks
	rtt     *model.TCPInfoSocket
	events  *uint64
	process *model.ProcessStats
	numa    *numaInterrupts
	memory  *numaMemory
}

type tcpDelta struct {
	retransmits, outbound uint64
}

type interfaceDelta struct {
	drops, errors uint64
}

type receiveCPU struct {
	cpu   int
	total uint64
	share float64
	busy  cpuBusyDelta
}

// Older recordings have no manifest. In that case use the samples themselves.
func collectorAvailable(r model.Recording, name string) bool {
	for _, c := range r.Collectors {
		if c.CollectorName == name {
			return c.Status == model.CollectorEnabled
		}
	}
	return true
}

func featureAvailable(r model.Recording, name string) bool {
	f, found := findEBPFFeature(r, name)
	return !found || f.Status == model.CollectorEnabled
}

func retransmitEventsAvailable(stats *model.EBPFStats) bool {
	if stats == nil {
		return false
	}
	for _, failure := range stats.FeatureErrors {
		if failure.Name == model.EBPFFeatureTCPRetransmitEvents {
			return false
		}
	}
	return true
}

func measureInterval(r model.Recording) intervalMetrics {
	var m intervalMetrics
	if len(r.Samples) < 2 {
		return m
	}
	m.resets = detectCounterResets(r.Samples, r.Version >= 3)
	m.numa = measureNUMAInterrupts(r)
	m.memory = measureNUMAMemory(r)
	first, last := &r.Samples[0], &r.Samples[len(r.Samples)-1]
	tcp := !m.resets.tcp && collectorAvailable(r, "proc_tcp")
	iface := !m.resets.iface && collectorAvailable(r, "interface_stats")
	qdisc := !m.resets.qdisc && collectorAvailable(r, "tc_qdisc")
	events := !m.resets.ebpf && collectorAvailable(r, "ebpf_tcp_retransmit") && featureAvailable(r, model.EBPFFeatureTCPRetransmitEvents)
	if collectorAvailable(r, "proc_tcp_sockets") && first.TCPSockets != nil {
		q := first.TCPSockets
		m.queues = &queuePeaks{first: q, rx: q, tx: q, combined: q}
	}
	for i := range r.Samples {
		s := &r.Samples[i]
		tcp = tcp && s.TCP != nil
		iface = iface && s.Interface != nil
		if s.TCPSockets == nil {
			m.queues = nil
		} else if m.queues != nil {
			m.queues.observe(s.TCPSockets)
		}
		// RTT is an observed maximum. ss can list sockets without RTT.
		if s.TCPInfo != nil {
			for j := range s.TCPInfo.Sockets {
				socket := &s.TCPInfo.Sockets[j]
				if socket.RTTMillis > 0 && (m.rtt == nil || socket.RTTMillis > m.rtt.RTTMillis) {
					m.rtt = socket
				}
			}
		}
		if qdisc && i > 0 {
			m.qdiscs, qdisc = qdiscDeltas(first.Qdisc, s.Qdisc)
		}
		events = events && retransmitEventsAvailable(s.EBPF)
	}
	if collectorAvailable(r, "proc_pid_schedstat") {
		if process, ok := processDelta(r.Samples); ok {
			m.process = &process
		}
	}
	if tcp {
		m.tcp = &tcpDelta{retransmits: last.TCP.Retransmits - first.TCP.Retransmits, outbound: last.TCP.OutSegments - first.TCP.OutSegments}
	}
	if iface {
		a, b := first.Interface, last.Interface
		m.iface = &interfaceDelta{
			drops:  (b.RXDropped - a.RXDropped) + (b.TXDropped - a.TXDropped),
			errors: (b.RXErrors - a.RXErrors) + (b.TXErrors - a.TXErrors),
		}
	}
	if events {
		count := last.EBPF.TCPRetransmitEvents - first.EBPF.TCPRetransmitEvents
		m.events = &count
	}
	if !m.resets.softirq && collectorAvailable(r, "proc_softirq") {
		m.receive = measureReceiveCPU(r)
	}
	return m
}

func measureReceiveCPU(r model.Recording) *receiveCPU {
	first, last := &r.Samples[0], &r.Samples[len(r.Samples)-1]
	deltas, total, ok := softIRQNetRXDeltas(first.SoftIRQ, last.SoftIRQ)
	if !ok || total == 0 {
		return nil
	}
	cpu, top, _ := largestCPUDelta(deltas)
	result := &receiveCPU{cpu: cpu, total: total, share: float64(top) / float64(total)}
	validCPU := collectorAvailable(r, "proc_cpu")
	for i := 1; i < len(r.Samples); i++ {
		prev, curr := &r.Samples[i-1], &r.Samples[i]
		if _, _, ok := softIRQNetRXDeltas(prev.SoftIRQ, curr.SoftIRQ); !ok {
			return nil
		}
		// Short intervals may have no new CPU ticks. Only require a
		// positive denominator over the entire recording.
		if validCPU {
			_, validCPU = cpuBusyDeltas(prev.CPU, curr.CPU)
		}
	}
	if validCPU {
		busy, _ := cpuBusyDeltas(first.CPU, last.CPU)
		result.busy = busy[cpu]
	}
	return result
}

// RX, TX and the largest combined queue snapshot can peak at different times.
type queuePeaks struct {
	first, rx, tx, combined *model.TCPSocketStats
}

func (p *queuePeaks) observe(s *model.TCPSocketStats) {
	if s.RXQueue > p.rx.RXQueue {
		p.rx = s
	}
	if s.TXQueue > p.tx.TXQueue {
		p.tx = s
	}
	if tcpSocketQueuedBytes(*s) > tcpSocketQueuedBytes(*p.combined) {
		p.combined = s
	}
}

func tcpSocketQueuedBytes(stats model.TCPSocketStats) uint64 {
	total := stats.RXQueue + stats.TXQueue
	if total > 0 {
		return total
	}
	for _, queue := range stats.TopQueues {
		total += queue.RXQueue + queue.TXQueue
	}
	return total
}
