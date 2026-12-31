package collect

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/eraycep/netdiag/internal/model"
)

func TestReadNUMATopology(t *testing.T) {
	node := func(n int) *int { return &n }
	twoNodes := map[string]string{"node0": "0-1,4\n", "node1": "2-3\n"}
	two := []model.NUMANode{{Node: 0, CPUs: []int{0, 1, 4}}, {Node: 1, CPUs: []int{2, 3}}}
	tests := []struct {
		name    string
		nodes   map[string]string
		nic     string // empty means no numa_node file
		iface   string
		want    model.NUMATopology
		wantErr string
	}{
		{name: "two nodes", nodes: twoNodes, nic: "1\n", want: model.NUMATopology{InterfaceNode: node(1), Nodes: two}},
		{name: "unknown NIC node", nodes: twoNodes, nic: "-1\n", want: model.NUMATopology{Nodes: two}, wantErr: "does not know the NUMA node"},
		{name: "virtual interface", nodes: twoNodes, want: model.NUMATopology{Nodes: two}, wantErr: "does not expose a NUMA node"},
		{name: "invalid NIC node", nodes: twoNodes, nic: "x\n", want: model.NUMATopology{Nodes: two}, wantErr: "parse NUMA node"},
		{name: "single node", nodes: map[string]string{"node0": "0-1\n"}, nic: "-1\n", want: model.NUMATopology{Nodes: []model.NUMANode{{Node: 0, CPUs: []int{0, 1}}}}},
		{name: "numeric order and memory-only node", nodes: map[string]string{"node10": "\n", "node2": "0\n"}, nic: "2\n",
			want: model.NUMATopology{InterfaceNode: node(2), Nodes: []model.NUMANode{{Node: 2, CPUs: []int{0}}, {Node: 10, CPUs: []int{}}}}},
		{name: "invalid CPU list", nodes: map[string]string{"node0": "0-x\n"}, nic: "0\n", wantErr: "parse CPUs of NUMA node 0"},
		{name: "no NUMA support", nic: "0\n", wantErr: "read NUMA nodes"},
		{name: "path traversal", nodes: twoNodes, iface: "../eth0", wantErr: "invalid interface name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sys := t.TempDir()
			write := func(path, value string) {
				t.Helper()
				path = filepath.Join(sys, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for name, cpus := range tt.nodes {
				write("devices/system/node/"+name+"/cpulist", cpus)
				write("devices/system/node/possible", "0-1\n")
			}
			if tt.nic != "" {
				write("class/net/eth0/device/numa_node", tt.nic)
			}
			iface := tt.iface
			if iface == "" {
				iface = "eth0"
			}
			got, err := Collector{SysRoot: sys}.ReadNUMATopology(iface)
			assertErrorContains(t, err, tt.wantErr)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestReadNUMAMemory(t *testing.T) {
	const valid = "numa_hit 10\nnuma_miss 1\nnuma_foreign 2\ninterleave_hit 3\nlocal_node 7\nother_node 4\n"
	want := model.NUMAMemoryStats{Node: 2, NUMAHit: 10, NUMAMiss: 1, NUMAForeign: 2, LocalNode: 7, OtherNode: 4}
	tests := []struct {
		name, data, wantErr string
	}{
		{name: "valid", data: valid},
		{name: "missing counter", data: "numa_hit 10\n", wantErr: "numa_miss is missing"},
		{name: "invalid counter", data: "numa_hit x\n", wantErr: "parse memory counters of NUMA node 2"},
		{name: "missing file", wantErr: "read memory counters of NUMA node 2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sys := t.TempDir()
			dir := filepath.Join(sys, "devices/system/node/node2")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if tt.data != "" {
				if err := os.WriteFile(filepath.Join(dir, "numastat"), []byte(tt.data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Collector{SysRoot: sys}.ReadNUMAMemory([]model.NUMANode{{Node: 2}})
			assertErrorContains(t, err, tt.wantErr)
			if tt.wantErr == "" && !reflect.DeepEqual(got, []model.NUMAMemoryStats{want}) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}
