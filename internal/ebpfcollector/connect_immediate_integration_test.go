package ebpfcollector

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const immediateHelperEnvironment = "NETDIAG_CONNECT_IMMEDIATE_HELPER"

func TestTCPConnectLatencyImmediateErrorsIntegration(t *testing.T) {
	if os.Getenv(rootTestsEnvironment) != "1" {
		t.Skip("set NETDIAG_ROOT_TESTS=1 and run as root to enable")
	}
	if os.Geteuid() != 0 {
		t.Fatal("integration test requires root and network namespace capabilities")
	}
	unshare := requireExecutable(t, "unshare")
	ip := requireExecutable(t, "ip")
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, unshare, "--net", os.Args[0], "-test.run=^TestTCPConnectImmediateErrorHelper$", "-test.v")
			cmd.Env = append(os.Environ(), immediateHelperEnvironment+"="+network, "NETDIAG_IP_PATH="+ip)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("isolated %s immediate-error test failed: %v\n%s", network, err, output)
			}
			t.Logf("%s", output)
		})
	}
}

// Runs only inside the new network namespace, with no external routes.
func TestTCPConnectImmediateErrorHelper(t *testing.T) {
	network := os.Getenv(immediateHelperEnvironment)
	if network == "" {
		t.Skip("integration test helper")
	}
	if network != "tcp4" && network != "tcp6" {
		t.Fatalf("unexpected network %q", network)
	}
	if os.Getenv(rootTestsEnvironment) != "1" || os.Geteuid() != 0 {
		t.Fatal("helper requires privileged root integration mode")
	}
	runCommand(t, os.Getenv("NETDIAG_IP_PATH"), "link", "set", "lo", "up")
	collector, err := newConnectCollector(int32(os.Getpid()))
	if err != nil {
		t.Fatalf("initialize filtered connect collector: %v", err)
	}
	defer collector.Close()
	before, err := collector.Sample()
	if err != nil {
		t.Fatal(err)
	}
	if before.ImmediateErrors == nil {
		t.Fatal("immediate-error counter unavailable")
	}

	// Native sockets avoid IPv4-mapped IPv6 nesting. Pin the thread so the map
	// lookup below checks the exact pid_tgid used by the connect syscall.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	family, probe := unix.AF_INET, uint64(0)
	var destination unix.Sockaddr = &unix.SockaddrInet4{Port: 18080, Addr: [4]byte{198, 51, 100, 1}}
	if network == "tcp6" {
		family, probe = unix.AF_INET6, 1
		destination = &unix.SockaddrInet6{Port: 18080, Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}}
	}
	key := tcpConnectConnectCallKey{PidTgid: uint64(os.Getpid())<<32 | uint64(unix.Gettid()), Probe: probe}
	const attempts = 10
	for i := 0; i < attempts; i++ {
		fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			t.Fatalf("create %s socket: %v", network, err)
		}
		connectErr := unix.Connect(fd, destination)
		var socketPointer uint64
		lookupErr := collector.objects.TcpConnectCalls.Lookup(&key, &socketPointer)
		starts := collector.objects.TcpConnectStarts.Iterate()
		var start tcpConnectConnectStart
		leftoverStart := starts.Next(&socketPointer, &start)
		startErr := starts.Err()
		closeErr := unix.Close(fd)
		if !errors.Is(connectErr, unix.ENETUNREACH) {
			t.Fatalf("expected ENETUNREACH, got %v", connectErr)
		}
		if closeErr != nil {
			t.Fatalf("close socket: %v", closeErr)
		}
		if !errors.Is(lookupErr, ebpf.ErrKeyNotExist) {
			t.Fatalf("call entry remained after attempt %d: lookup error=%v", i+1, lookupErr)
		}
		// Check before close can trigger additional state-change cleanup.
		if leftoverStart {
			t.Fatalf("start entry remained after connect returned on attempt %d", i+1)
		}
		if startErr != nil {
			t.Fatal(startErr)
		}
	}
	after, err := collector.Sample()
	if err != nil {
		t.Fatal(err)
	}
	if after.ImmediateErrors == nil {
		t.Fatal("immediate-error counter unavailable")
	}
	old, current := *before.ImmediateErrors, *after.ImmediateErrors
	if current < old || current-old != attempts {
		t.Fatalf("expected %d immediate errors: before=%d after=%d", attempts, old, current)
	}

	// With the process filter, neither map should contain unrelated host entries.
	var call tcpConnectConnectCallKey
	var socketPointer uint64
	calls := collector.objects.TcpConnectCalls.Iterate()
	if calls.Next(&call, &socketPointer) {
		t.Fatalf("leftover invocation state: %+v", call)
	}
	if err := calls.Err(); err != nil {
		t.Fatal(err)
	}
	starts := collector.objects.TcpConnectStarts.Iterate()
	var start tcpConnectConnectStart
	if starts.Next(&socketPointer, &start) {
		t.Fatal("leftover connect start after immediate errors")
	}
	if err := starts.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: immediate errors %d -> %d; invocation and start maps empty", network, old, current)
}
