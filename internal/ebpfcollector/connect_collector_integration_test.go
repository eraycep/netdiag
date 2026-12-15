package ebpfcollector

import (
	"errors"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTCPConnectLatencyIntegration(t *testing.T) {
	testTCPConnectLatencyIntegration(t, "tcp4", "127.0.0.1")
}

func TestTCPConnectLatencyIPv6Integration(t *testing.T) {
	testTCPConnectLatencyIntegration(t, "tcp6", "::1")
}

func TestTCPConnectLatencyClosedBeforeEstablishedIntegration(t *testing.T) {
	if os.Getenv(rootTestsEnvironment) != "1" {
		t.Skip("set NETDIAG_ROOT_TESTS=1 and run as root to enable")
	}
	if os.Geteuid() != 0 {
		t.Fatal("integration test requires root or equivalent BPF capabilities")
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			collector, err := NewConnectCollector()
			if err != nil {
				t.Fatalf("initialize connect collector: %v", err)
			}
			defer collector.Close()
			address := nonListeningLoopbackAddress(t, network)
			before, err := collector.Sample()
			if err != nil {
				t.Fatal(err)
			}
			const attempts = 10
			for i := 0; i < attempts; i++ {
				conn, err := net.DialTimeout(network, address, time.Second)
				if conn != nil {
					conn.Close()
				}
				if !errors.Is(err, unix.ECONNREFUSED) {
					t.Fatalf("expected connection refused, got %v", err)
				}
			}
			after, err := collector.Sample()
			if err != nil {
				t.Fatal(err)
			}
			if before.ClosedBeforeEstablished == nil || after.ClosedBeforeEstablished == nil {
				t.Fatal("closed-before-establishment counter was not collected")
			}
			beforeCount, afterCount := *before.ClosedBeforeEstablished, *after.ClosedBeforeEstablished
			if afterCount < beforeCount || afterCount-beforeCount < attempts {
				t.Fatalf("expected at least %d tracked closes: before=%d after=%d", attempts, beforeCount, afterCount)
			}
			t.Logf("tracked closes before establishment: %d -> %d", beforeCount, afterCount)
		})
	}
}

// Keep a port bound without listening, so it refuses connects and cannot be
// taken by another listener between selecting the port and running the test.
func nonListeningLoopbackAddress(t *testing.T, network string) string {
	t.Helper()
	family, address := unix.AF_INET, "127.0.0.1"
	var bindAddress unix.Sockaddr = &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	if network == "tcp6" {
		family, address = unix.AF_INET6, "::1"
		bindAddress = &unix.SockaddrInet6{Addr: [16]byte{15: 1}}
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Bind(fd, bindAddress); err != nil {
		t.Fatal(err)
	}
	bound, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	switch addr := bound.(type) {
	case *unix.SockaddrInet4:
		port = addr.Port
	case *unix.SockaddrInet6:
		port = addr.Port
	default:
		t.Fatalf("unexpected socket address: %T", bound)
	}
	return net.JoinHostPort(address, strconv.Itoa(port))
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
