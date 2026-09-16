package ebpfcollector

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestTCPConnectLatencyIntegration(t *testing.T) {
	testTCPConnectLatencyIntegration(t, "tcp4", "127.0.0.1")
}

func TestTCPConnectLatencyIPv6Integration(t *testing.T) {
	testTCPConnectLatencyIntegration(t, "tcp6", "::1")
}

func testTCPConnectLatencyIntegration(t *testing.T, network, address string) {
	t.Helper()

	if os.Getenv(rootTestsEnvironment) != "1" {
		t.Skip("set NETDIAG_ROOT_TESTS=1 and run as root to enable")
	}
	if os.Geteuid() != 0 {
		t.Fatal("integration test requires root or equivalent BPF capabilities")
	}

	collector, err := NewConnectCollector()
	if err != nil {
		t.Fatalf("initialize eBPF connect collector: %v", err)
	}
	defer collector.Close()

	before, err := collector.Sample()
	if err != nil {
		t.Fatalf("sample before connects: %v", err)
	}

	runLocalConnects(t, network, address, 10)

	after, err := collector.Sample()
	if err != nil {
		t.Fatalf("sample after connects: %v", err)
	}

	if !connectBucketsIncreased(before.LatencyBuckets, after.LatencyBuckets) {
		t.Fatalf("connect latency buckets did not increase for %s %s: before=%v after=%v", network, address, before.LatencyBuckets, after.LatencyBuckets)
	}
}

func runLocalConnects(t *testing.T, network, address string, count int) {
	t.Helper()

	listener, err := net.Listen(network, net.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatalf("listen on %s %s: %v", network, address, err)
	}
	defer listener.Close()

	accepted := make(chan struct{})
	acceptErr := make(chan error, 1)
	go func() {
		defer close(accepted)
		for i := 0; i < count; i++ {
			conn, err := listener.Accept()
			if err != nil {
				acceptErr <- err
				return
			}
			conn.Close()
		}
	}()

	for i := 0; i < count; i++ {
		conn, err := net.DialTimeout(network, listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("dial %s %s: %v", network, listener.Addr().String(), err)
		}
		conn.Close()
	}

	select {
	case <-accepted:
	case err := <-acceptErr:
		t.Fatalf("accept local connects: %v", err)
	case <-time.After(time.Second):
		t.Fatal("timed out accepting local connects")
	}
}

func connectBucketsIncreased(before, after []uint64) bool {
	if len(before) != len(after) {
		return false
	}
	for i := range before {
		if after[i] > before[i] {
			return true
		}
	}
	return false
}
