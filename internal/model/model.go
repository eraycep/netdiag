package model

import "time"

const FormatVersion = 16

const (
	EBPFFeatureTCPRetransmitEvents    = "tcp_retransmit_events"
	EBPFFeatureTCPRetransmitIPv4Flows = "tcp_retransmit_ipv4_flows"
	EBPFFeatureTCPRetransmitIPv6Flows = "tcp_retransmit_ipv6_flows"
	EBPFFeatureTCPConnectLatency      = "tcp_connect_latency"
)

type CollectorStatus string

const (
	CollectorEnabled     CollectorStatus = "enabled"
	CollectorUnavailable CollectorStatus = "unavailable"
	CollectorDisabled    CollectorStatus = "disabled"
)

type Recording struct {
	Version   int       `json:"version"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	Host      Host      `json:"host"`
	Interface string    `json:"interface,omitempty"`
	PID       int       `json:"pid,omitempty"`
	// Read once: placement does not change during a capture. Nil means not
	// collected, including captures written before this field.
	NUMA         *NUMATopology       `json:"numa,omitempty"`
	Samples      []Sample            `json:"samples"`
	Collectors   []CollectorManifest `json:"collectors"`
	EBPFFeatures []EBPFFeatureStatus `json:"ebpf_features,omitempty"`
}

type NUMATopology struct {
	// Nil when the kernel does not report the selected interface's node.
	InterfaceNode *int       `json:"interface_node,omitempty"`
	Nodes         []NUMANode `json:"nodes"`
}

type NUMANode struct {
	Node int   `json:"node"`
	CPUs []int `json:"cpus"`
}

type Host struct {
	Hostname string `json:"hostname"`
	Kernel   string `json:"kernel"`
}

type Sample struct {
	Timestamp    time.Time       `json:"timestamp"`
	TCP          *TCPStats       `json:"tcp"`
	TCPSockets   *TCPSocketStats `json:"tcp_sockets"`
	TCPInfo      *TCPInfoStats   `json:"tcp_info,omitempty"`
	SoftIRQ      SoftIRQStats    `json:"softirq"`
	Interface    *InterfaceStats `json:"interface,omitempty"`
	EBPF         *EBPFStats      `json:"ebpf,omitempty"`
	ElapsedNanos int64           `json:"elapsed_ns"`
	IRQ          IRQStats        `json:"irq"`
	Qdisc        QdiscStats      `json:"qdisc"`
	CPU          CPUStats        `json:"cpu"`
	Process      *ProcessStats   `json:"process,omitempty"`
	// Only collected on hosts with more than one NUMA node.
	NUMAMemory []NUMAMemoryStats `json:"numa_memory,omitempty"`
}

// NUMAMemoryStats holds one node's cumulative page allocation counters. They
// are host-wide and named after the kernel's numastat fields.
type NUMAMemoryStats struct {
	Node int `json:"node"`
	// Allocated here as intended, or here although another node was preferred.
	NUMAHit  uint64 `json:"numa_hit"`
	NUMAMiss uint64 `json:"numa_miss"`
	// Intended for this node but allocated on another one.
	NUMAForeign uint64 `json:"numa_foreign"`
	// Allocated here by a CPU on this node, or by a CPU on another node.
	LocalNode uint64 `json:"local_node"`
	OtherNode uint64 `json:"other_node"`
}

type TCPStats struct {
	InSegments  uint64 `json:"in_segments"`
	OutSegments uint64 `json:"out_segments"`
	Retransmits uint64 `json:"retransmits"`
	InErrors    uint64 `json:"in_errors"`
}

type TCPSocketStats struct {
	Sockets            uint64           `json:"sockets"`
	Established        uint64           `json:"established"`
	TXQueue            uint64           `json:"tx_queue"`
	RXQueue            uint64           `json:"rx_queue"`
	MaxTXQueue         uint64           `json:"max_tx_queue"`
	MaxRXQueue         uint64           `json:"max_rx_queue"`
	NonZeroTXSockets   uint64           `json:"nonzero_tx_sockets"`
	NonZeroRXSockets   uint64           `json:"nonzero_rx_sockets"`
	TopQueues          []TCPSocketQueue `json:"top_queues,omitempty"`
	TopQueuesTruncated bool             `json:"top_queues_truncated,omitempty"`
	SocketQueueCount   int              `json:"socket_queue_count,omitempty"`
}

type TCPSocketQueue struct {
	Protocol      string `json:"protocol"` // tcp4 or tcp6
	LocalAddress  string `json:"local_address"`
	LocalPort     uint16 `json:"local_port"`
	RemoteAddress string `json:"remote_address"`
	RemotePort    uint16 `json:"remote_port"`
	State         string `json:"state"`
	TXQueue       uint64 `json:"tx_queue"`
	RXQueue       uint64 `json:"rx_queue"`
}

type TCPInfoStats struct {
	Sockets   []TCPInfoSocket `json:"sockets,omitempty"`
	Count     int             `json:"count,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

type TCPInfoSocket struct {
	Protocol       string  `json:"protocol"`
	LocalAddress   string  `json:"local_address"`
	LocalPort      uint16  `json:"local_port"`
	RemoteAddress  string  `json:"remote_address"`
	RemotePort     uint16  `json:"remote_port"`
	State          string  `json:"state"`
	RTTMillis      float64 `json:"rtt_ms,omitempty"`
	RTTVarMillis   float64 `json:"rtt_var_ms,omitempty"`
	CongestionWnd  uint64  `json:"cwnd,omitempty"`
	BytesAcked     uint64  `json:"bytes_acked,omitempty"`
	BytesReceived  uint64  `json:"bytes_received,omitempty"`
	Retransmission string  `json:"retrans,omitempty"`
}

type IRQStats struct {
	IRQs []IRQLineStats `json:"irqs"`
}

type IRQLineStats struct {
	IRQ      string   `json:"irq"`
	Name     string   `json:"name"`
	Counts   []uint64 `json:"counts"`
	CPUs     []int    `json:"cpus"`
	Affinity []int    `json:"affinity,omitempty"`
}

type SoftIRQStats struct {
	NetRX uint64            `json:"net_rx"`
	NetTX uint64            `json:"net_tx"`
	CPUs  []SoftIRQCPUStats `json:"cpus"`
}

type SoftIRQCPUStats struct {
	CPU   int    `json:"cpu"`
	NetRX uint64 `json:"net_rx"`
	NetTX uint64 `json:"net_tx"`
}

type QdiscStats struct {
	Qdiscs []QdiscLineStats `json:"qdiscs"`
}

type QdiscLineStats struct {
	Interface string `json:"interface"`
	Kind      string `json:"kind"`
	Handle    string `json:"handle,omitempty"`
	Parent    string `json:"parent,omitempty"`

	Bytes          uint64 `json:"bytes"`
	Packets        uint64 `json:"packets"`
	Drops          uint64 `json:"drops"`
	Overlimits     uint64 `json:"overlimits"`
	Requeues       uint64 `json:"requeues"`
	BacklogBytes   uint64 `json:"backlog_bytes"`
	BacklogPackets uint64 `json:"backlog_packets"`
}

type CPUStats struct {
	CPUs         []CPUTimeStats    `json:"cpus"`
	ProcsRunning uint64            `json:"procs_running"`
	Pressure     *CPUPressureStats `json:"pressure,omitempty"`
}

type CPUTimeStats struct {
	CPU     int    `json:"cpu"`
	User    uint64 `json:"user"`
	Nice    uint64 `json:"nice"`
	System  uint64 `json:"system"`
	Idle    uint64 `json:"idle"`
	IOWait  uint64 `json:"iowait"`
	IRQ     uint64 `json:"irq"`
	SoftIRQ uint64 `json:"softirq"`
	Steal   uint64 `json:"steal"`
}

type ProcessStats struct {
	PID               int    `json:"pid"`
	RuntimeNanos      uint64 `json:"runtime_ns"`
	RunqueueWaitNanos uint64 `json:"runqueue_wait_ns"`
	Timeslices        uint64 `json:"timeslices"`
}

type CPUPressureStats struct {
	SomeAvg10  float64 `json:"some_avg10"`
	SomeAvg60  float64 `json:"some_avg60"`
	SomeAvg300 float64 `json:"some_avg300"`
	SomeTotal  uint64  `json:"some_total"`
	FullAvg10  float64 `json:"full_avg10"`
	FullAvg60  float64 `json:"full_avg60"`
	FullAvg300 float64 `json:"full_avg300"`
	FullTotal  uint64  `json:"full_total"`
}

type InterfaceStats struct {
	RXPackets uint64 `json:"rx_packets"`
	TXPackets uint64 `json:"tx_packets"`
	RXBytes   uint64 `json:"rx_bytes"`
	TXBytes   uint64 `json:"tx_bytes"`
	RXDropped uint64 `json:"rx_dropped"`
	TXDropped uint64 `json:"tx_dropped"`
	RXErrors  uint64 `json:"rx_errors"`
	TXErrors  uint64 `json:"tx_errors"`
}

type EBPFStats struct {
	TCPConnect                      *EBPFConnectStats   `json:"tcp_connect,omitempty"`
	TCPRetransmitEvents             uint64              `json:"tcp_retransmit_events"`
	TCPRetransmitFlows              []TCPRetransmitFlow `json:"tcp_retransmit_flows,omitempty"`
	TCPRetransmitFlowsTruncated     bool                `json:"tcp_retransmit_flows_truncated,omitempty"`
	TCPRetransmitFlowCount          int                 `json:"tcp_retransmit_flow_count,omitempty"`
	TCPRetransmitFlowsOmittedReason string              `json:"tcp_retransmit_flows_omitted_reason,omitempty"`
	FeatureErrors                   []EBPFFeatureError  `json:"feature_errors,omitempty"`
}

type EBPFFeatureError struct {
	Name  string `json:"name"`
	Error string `json:"error"`
}

type EBPFFeatureStatus struct {
	Name            string          `json:"name"`
	Status          CollectorStatus `json:"status"`
	Reason          string          `json:"reason,omitempty"`
	VisibilityScope string          `json:"visibility_scope"`
}

type TCPRetransmitFlow struct {
	SourceAddress      string `json:"source_address"`
	DestinationAddress string `json:"destination_address"`
	SourcePort         uint16 `json:"source_port"`
	DestinationPort    uint16 `json:"destination_port"`
	Retransmits        uint64 `json:"retransmits"`
	Protocol           string `json:"protocol,omitempty"`
}

type CollectorManifest struct {
	CollectorName   string          `json:"collector_name"`
	Status          CollectorStatus `json:"status"`
	VisibilityScope string          `json:"visibility_scope"`
	FailureReason   string          `json:"failure_reason,omitempty"`
}

type EBPFConnectStats struct {
	// Cumulative negative tcp_v4_connect/tcp_v6_connect function returns.
	// Not unique failed connections: nested calls and tracked closes can overlap.
	// Nil means not collected, including older captures.
	ImmediateErrors *uint64 `json:"immediate_errors,omitempty"`
	// Cumulative tracked sockets closed before establishment. This excludes
	// immediate errors without a close transition and starts lost to eviction.
	// Nil means not collected (including captures written before this field).
	ClosedBeforeEstablished *uint64 `json:"closed_before_established,omitempty"`
	// Disjoint cumulative counts: <1ms, [1,5)ms, [5,10)ms, [10,50)ms,
	// [50,100)ms, [100,500)ms, and >=500ms. Only completed connects count.
	LatencyBuckets []uint64 `json:"latency_buckets,omitempty"`
}
