package analysis

import (
	"fmt"
	"slices"
	"sort"

	"github.com/eraycep/netdiag/internal/model"
)

const (
	minInterfaceInterrupts = uint64(1000)
	remoteInterruptShare   = 0.50
)

// numaInterrupts splits the selected interface's interrupts by whether the CPU
// that handled them shares the interface's NUMA node.
type numaInterrupts struct {
	interfaceNode int
	total, remote uint64
	remoteByIRQ   []irqRemote
}

type irqRemote struct {
	irq, name     string
	total, remote uint64
}

func (n *numaInterrupts) remoteShare() float64 {
	if n.total == 0 {
		return 0
	}
	return float64(n.remote) / float64(n.total)
}

func numaNodeByCPU(topology *model.NUMATopology) map[int]int {
	nodes := make(map[int]int)
	if topology != nil {
		for _, node := range topology.Nodes {
			for _, cpu := range node.CPUs {
				nodes[cpu] = node.Node
			}
		}
	}
	return nodes
}

// measureNUMAInterrupts returns nil when locality is unknown or meaningless:
// the interface's node is unknown or has no CPUs, all CPUs share one node, or
// the interrupt counters have gaps, resets or a changed CPU or IRQ set.
func measureNUMAInterrupts(r model.Recording) *numaInterrupts {
	if r.NUMA == nil || r.NUMA.InterfaceNode == nil || len(r.Samples) < 2 ||
		!collectorAvailable(r, "numa_topology") || !collectorAvailable(r, "proc_interrupts") {
		return nil
	}
	result := &numaInterrupts{interfaceNode: *r.NUMA.InterfaceNode}
	nodeByCPU := numaNodeByCPU(r.NUMA)
	var local, remote bool
	for _, node := range nodeByCPU {
		local = local || node == result.interfaceNode
		remote = remote || node != result.interfaceNode
	}
	if !local || !remote {
		return nil
	}

	first, last := r.Samples[0].IRQ.IRQs, r.Samples[len(r.Samples)-1].IRQ.IRQs
	if len(first) == 0 {
		return nil
	}
	for i := 1; i < len(r.Samples); i++ {
		if !irqCountersContinuous(r.Samples[i-1].IRQ.IRQs, r.Samples[i].IRQ.IRQs) {
			return nil
		}
	}
	for i, line := range last {
		irq := irqRemote{irq: line.IRQ, name: line.Name}
		for j, cpu := range line.CPUs {
			growth := line.Counts[j] - first[i].Counts[j]
			if growth == 0 {
				continue
			}
			node, ok := nodeByCPU[cpu]
			if !ok {
				return nil
			}
			irq.total += growth
			if node != result.interfaceNode {
				irq.remote += growth
			}
		}
		result.total += irq.total
		result.remote += irq.remote
		if irq.remote > 0 {
			result.remoteByIRQ = append(result.remoteByIRQ, irq)
		}
	}
	sort.SliceStable(result.remoteByIRQ, func(i, j int) bool {
		return result.remoteByIRQ[i].remote > result.remoteByIRQ[j].remote
	})
	return result
}

// The kernel lists interrupts in a stable order, so a mismatch means that the
// set changed.
func irqCountersContinuous(previous, current []model.IRQLineStats) bool {
	if len(previous) != len(current) {
		return false
	}
	for i := range current {
		p, c := previous[i], current[i]
		if p.IRQ != c.IRQ || !slices.Equal(p.CPUs, c.CPUs) || len(p.Counts) != len(p.CPUs) || len(c.Counts) != len(c.CPUs) {
			return false
		}
		for j := range c.Counts {
			if c.Counts[j] < p.Counts[j] {
				return false
			}
		}
	}
	return true
}

// Remote interrupts can be deliberate and harmless, so this is context for the
// other findings rather than a warning.
func analyzeNUMAInterrupts(n *numaInterrupts, iface string) (Finding, bool) {
	if n == nil || n.total < minInterfaceInterrupts || n.remoteShare() < remoteInterruptShare {
		return Finding{}, false
	}
	evidence := []string{fmt.Sprintf(
		"%d of %d %s interrupts (%.1f%%) were handled by CPUs outside its NUMA node %d",
		n.remote, n.total, iface, n.remoteShare()*100, n.interfaceNode,
	)}
	for _, irq := range n.remoteByIRQ[:min(3, len(n.remoteByIRQ))] {
		evidence = append(evidence, fmt.Sprintf("IRQ %s (%s): %d of %d interrupts were remote", irq.irq, irq.name, irq.remote, irq.total))
	}
	return Finding{
		Severity: "info", Confidence: "confirmed",
		Summary:  "Most interface interrupts were handled on a remote NUMA node",
		Evidence: evidence,
		NextStep: "If latency or per-packet CPU cost matters, compare with IRQs and application workers placed on the interface's node. Remote placement can be intentional and is not a fault by itself.",
	}, true
}

func numaCPUEvidence(r model.Recording, cpu int) []string {
	if r.NUMA == nil || r.NUMA.InterfaceNode == nil || len(r.NUMA.Nodes) < 2 {
		return nil
	}
	node, ok := numaNodeByCPU(r.NUMA)[cpu]
	if !ok {
		return nil
	}
	return []string{fmt.Sprintf("CPU%d is on NUMA node %d; %s is attached to node %d", cpu, node, r.Interface, *r.NUMA.InterfaceNode)}
}

func numaInterruptsDisplay(n *numaInterrupts) string {
	if n == nil {
		return "unavailable"
	}
	if n.total == 0 {
		return "0 interrupts (remote share unavailable)"
	}
	return fmt.Sprintf("%d/%d interrupts (%.1f%%)", n.remote, n.total, n.remoteShare()*100)
}

// numaMemory is the growth of the host-wide page allocation counters.
type numaMemory struct {
	total  uint64
	remote uint64 // allocated on a node other than the allocating CPU's
	missed uint64 // allocated on a node other than the preferred one
}

// measureNUMAMemory returns nil when the counters have gaps, resets or a
// changed node set, or did not grow. They stay at zero when vm.numa_stat is 0.
func measureNUMAMemory(r model.Recording) *numaMemory {
	if len(r.Samples) < 2 || !collectorAvailable(r, "numa_memory") {
		return nil
	}
	var result numaMemory
	for i := 1; i < len(r.Samples); i++ {
		previous, current := r.Samples[i-1].NUMAMemory, r.Samples[i].NUMAMemory
		if len(previous) < 2 || len(previous) != len(current) {
			return nil
		}
		for j, c := range current {
			p := previous[j]
			if p.Node != c.Node || c.LocalNode < p.LocalNode || c.OtherNode < p.OtherNode || c.NUMAMiss < p.NUMAMiss {
				return nil
			}
			result.remote += c.OtherNode - p.OtherNode
			result.total += c.LocalNode - p.LocalNode + c.OtherNode - p.OtherNode
			result.missed += c.NUMAMiss - p.NUMAMiss
		}
	}
	if result.total == 0 {
		return nil
	}
	return &result
}

func numaMemoryEvidence(m *numaMemory) []string {
	if m == nil {
		return nil
	}
	evidence := []string{fmt.Sprintf(
		"host-wide, %d of %d page allocations (%.1f%%) were on a different node than the allocating CPU; this is not specific to network traffic",
		m.remote, m.total, float64(m.remote)/float64(m.total)*100,
	)}
	if m.missed > 0 {
		evidence = append(evidence, fmt.Sprintf("host-wide, %d page allocations missed their preferred NUMA node", m.missed))
	}
	return evidence
}

func numaMemoryDisplay(m *numaMemory) string {
	if m == nil {
		return "unavailable"
	}
	return fmt.Sprintf("%d/%d allocations (%.1f%%)", m.remote, m.total, float64(m.remote)/float64(m.total)*100)
}
