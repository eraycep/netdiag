package collect

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/eraycep/netdiag/internal/model"
)

// ReadNUMATopology reads the CPUs in each NUMA node and the node the interface
// is attached to. If only the interface's node is unknown, it returns the nodes
// along with an error. On a single-node host every CPU is local, so an unknown
// interface node is not an error.
func (c Collector) ReadNUMATopology(iface string) (model.NUMATopology, error) {
	if iface == "" || iface == "." || iface == ".." || strings.ContainsAny(iface, "/\\") {
		return model.NUMATopology{}, errors.New("invalid interface name")
	}
	nodes, err := c.readNUMANodes()
	if err != nil {
		return model.NUMATopology{}, err
	}
	topology := model.NUMATopology{Nodes: nodes}
	node, err := c.readInterfaceNUMANode(iface)
	if err != nil {
		if len(nodes) == 1 {
			return topology, nil
		}
		return topology, err
	}
	topology.InterfaceNode = &node
	return topology, nil
}

func (c Collector) readNUMANodes() ([]model.NUMANode, error) {
	base := filepath.Join(c.SysRoot, "devices/system/node")
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil, fmt.Errorf("read NUMA nodes: %w", err)
	}
	var nodes []model.NUMANode
	for _, entry := range entries {
		rawID, ok := strings.CutPrefix(entry.Name(), "node")
		if !ok {
			continue
		}
		id, err := strconv.Atoi(rawID)
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(base, entry.Name(), "cpulist"))
		if err != nil {
			return nil, fmt.Errorf("read CPUs of NUMA node %d: %w", id, err)
		}
		node := model.NUMANode{Node: id, CPUs: []int{}}
		// Memory-only nodes have an empty CPU list.
		if raw := strings.TrimSpace(string(data)); raw != "" {
			if node.CPUs, err = parseCPUList(raw); err != nil {
				return nil, fmt.Errorf("parse CPUs of NUMA node %d: %w", id, err)
			}
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		return nil, errors.New("no NUMA nodes found")
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Node < nodes[j].Node })
	return nodes, nil
}

func (c Collector) readInterfaceNUMANode(iface string) (int, error) {
	data, err := os.ReadFile(filepath.Join(c.SysRoot, "class/net", iface, "device/numa_node"))
	if errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("%s does not expose a NUMA node; select the physical interface behind a bond, bridge or VLAN", iface)
	}
	if err != nil {
		return 0, fmt.Errorf("read NUMA node of %s: %w", iface, err)
	}
	node, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("parse NUMA node of %s: %w", iface, err)
	}
	if node < 0 {
		return 0, fmt.Errorf("the kernel does not know the NUMA node of %s", iface)
	}
	return node, nil
}

func (c Collector) ReadNUMAMemory(nodes []model.NUMANode) ([]model.NUMAMemoryStats, error) {
	result := make([]model.NUMAMemoryStats, 0, len(nodes))
	for _, node := range nodes {
		data, err := os.ReadFile(filepath.Join(c.SysRoot, "devices/system/node", fmt.Sprintf("node%d", node.Node), "numastat"))
		if err != nil {
			return nil, fmt.Errorf("read memory counters of NUMA node %d: %w", node.Node, err)
		}
		stats, err := parseNUMAStat(string(data))
		if err != nil {
			return nil, fmt.Errorf("parse memory counters of NUMA node %d: %w", node.Node, err)
		}
		stats.Node = node.Node
		result = append(result, stats)
	}
	return result, nil
}

func parseNUMAStat(data string) (model.NUMAMemoryStats, error) {
	var stats model.NUMAMemoryStats
	missing := map[string]*uint64{
		"numa_hit":     &stats.NUMAHit,
		"numa_miss":    &stats.NUMAMiss,
		"numa_foreign": &stats.NUMAForeign,
		"local_node":   &stats.LocalNode,
		"other_node":   &stats.OtherNode,
	}
	for line := range strings.Lines(data) {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		target, ok := missing[fields[0]]
		if !ok {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return model.NUMAMemoryStats{}, fmt.Errorf("%s: %w", fields[0], err)
		}
		*target = value
		delete(missing, fields[0])
	}
	for _, name := range []string{"numa_hit", "numa_miss", "numa_foreign", "local_node", "other_node"} {
		if _, ok := missing[name]; ok {
			return model.NUMAMemoryStats{}, fmt.Errorf("%s is missing", name)
		}
	}
	return stats, nil
}
