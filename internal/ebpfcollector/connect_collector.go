package ebpfcollector

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/cilium/ebpf/link"
	"github.com/eraycep/netdiag/internal/model"
)

type ConnectCollector struct {
	objects tcpConnectObjects
	links   []link.Link
}

const tcpConnectLatencyBucketCount = 7

type connectLatencyBucketMap interface {
	Lookup(key, valueOut interface{}) error
}

func NewConnectCollector() (*ConnectCollector, error) {
	return newConnectCollector(0)
}

// A zero target observes the whole host. Tests use a process filter so unrelated
// traffic cannot satisfy their assertions.
func newConnectCollector(targetTGID int32) (*ConnectCollector, error) {
	// The kprobes read arguments from x86-64 registers. bpf2go embeds the same
	// object on every little-endian target, where it would record garbage.
	if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("tcp connect probes support amd64 only, not %s", runtime.GOARCH)
	}
	var objects tcpConnectObjects
	var links []link.Link
	spec, err := loadTcpConnect()
	if err != nil {
		return nil, fmt.Errorf("read tcp connect programs: %w", err)
	}
	target := spec.Variables["target_tgid"]
	if target == nil {
		return nil, errors.New("tcp connect process filter is missing from BPF object")
	}
	if err := target.Set(targetTGID); err != nil {
		return nil, fmt.Errorf("configure tcp connect process filter: %w", err)
	}
	if err := spec.LoadAndAssign(&objects, nil); err != nil {
		return nil, fmt.Errorf("load tcp connect programs: %w", err)
	}

	tcpV4Kprobe, err := link.Kprobe("tcp_v4_connect", objects.TcpV4Connect, nil)
	if err != nil {
		objects.Close()
		return nil, fmt.Errorf("attach tcp_v4_connect kprobe: %w", err)
	}
	links = append(links, tcpV4Kprobe)

	tcpV4Return, err := link.Kretprobe("tcp_v4_connect", objects.TcpV4ConnectReturn, nil)
	if err != nil {
		closeConnectResources(objects, links)
		return nil, fmt.Errorf("attach tcp_v4_connect return probe: %w", err)
	}
	links = append(links, tcpV4Return)

	tcpV6Kprobe, err := link.Kprobe("tcp_v6_connect", objects.TcpV6Connect, nil)
	if err != nil {
		closeConnectResources(objects, links)
		return nil, fmt.Errorf("attach tcp_v6_connect kprobe: %w", err)
	}
	links = append(links, tcpV6Kprobe)

	tcpV6Return, err := link.Kretprobe("tcp_v6_connect", objects.TcpV6ConnectReturn, nil)
	if err != nil {
		closeConnectResources(objects, links)
		return nil, fmt.Errorf("attach tcp_v6_connect return probe: %w", err)
	}
	links = append(links, tcpV6Return)

	setStateTracepoint, err := link.Tracepoint("sock", "inet_sock_set_state", objects.HandleSetState, nil)
	if err != nil {
		closeConnectResources(objects, links)
		return nil, fmt.Errorf("attach inet_sock_set_state tracepoint: %w", err)
	}
	links = append(links, setStateTracepoint)

	return &ConnectCollector{objects: objects, links: links}, nil
}

func (c *ConnectCollector) Close() error {
	if c == nil {
		return nil
	}
	return closeConnectResources(c.objects, c.links)
}

func closeConnectResources(objects tcpConnectObjects, links []link.Link) error {
	errs := make([]error, 0, len(links)+1)
	for _, attachedLink := range links {
		if attachedLink == nil {
			continue
		}
		errs = append(errs, attachedLink.Close())
	}
	errs = append(errs, objects.Close())
	return errors.Join(errs...)
}

func (c *ConnectCollector) Sample() (model.EBPFConnectStats, error) {
	if c == nil {
		return model.EBPFConnectStats{}, errors.New("eBPF connect collector is not initialized")
	}

	return readConnectStats(c.objects.TcpConnectLatencyBuckets, c.objects.TcpConnectFailed, c.objects.TcpConnectFailedImmediate)
}

func readConnectStats(bucketMap, failedMap, immediateMap connectLatencyBucketMap) (model.EBPFConnectStats, error) {
	buckets, err := readConnectLatencyBuckets(bucketMap)
	if err != nil {
		return model.EBPFConnectStats{}, err
	}
	var key uint32
	var closed uint64
	if err := failedMap.Lookup(&key, &closed); err != nil {
		return model.EBPFConnectStats{}, fmt.Errorf("read TCP connects closed before establishment: %w", err)
	}
	var immediate uint64
	if err := immediateMap.Lookup(&key, &immediate); err != nil {
		return model.EBPFConnectStats{}, fmt.Errorf("read TCP connect immediate errors: %w", err)
	}

	return model.EBPFConnectStats{
		LatencyBuckets:          buckets,
		ClosedBeforeEstablished: &closed,
		ImmediateErrors:         &immediate,
	}, nil
}

func readConnectLatencyBuckets(bucketMap connectLatencyBucketMap) ([]uint64, error) {
	buckets := make([]uint64, tcpConnectLatencyBucketCount)

	for i := range buckets {
		key := uint32(i)
		var value uint64

		if err := bucketMap.Lookup(&key, &value); err != nil {
			return nil, fmt.Errorf("read TCP connect latency bucket %d: %w", i, err)
		}

		buckets[i] = value
	}

	return buckets, nil
}
