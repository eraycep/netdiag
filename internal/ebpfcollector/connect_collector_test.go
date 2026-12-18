package ebpfcollector

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestConnectCollectorSampleNil(t *testing.T) {
	var collector *ConnectCollector

	_, err := collector.Sample()
	if err == nil {
		t.Fatal("Sample on nil collector succeeded, want error")
	}
	if !strings.Contains(err.Error(), "eBPF connect collector is not initialized") {
		t.Fatalf("Sample error = %q, want initialization error", err)
	}
}

func TestReadConnectStats(t *testing.T) {
	buckets := fakeConnectLatencyBucketMap{values: map[uint32]uint64{0: 5, 6: 2}}
	for _, closed := range []uint64{0, 12, 1 << 40} {
		immediate := closed * 2
		got, err := readConnectStats(buckets,
			fakeConnectLatencyBucketMap{values: map[uint32]uint64{0: closed}},
			fakeConnectLatencyBucketMap{values: map[uint32]uint64{0: immediate}})
		if err != nil {
			t.Fatal(err)
		}
		if got.ClosedBeforeEstablished == nil || *got.ClosedBeforeEstablished != closed || !reflect.DeepEqual(got.LatencyBuckets, []uint64{5, 0, 0, 0, 0, 0, 2}) {
			t.Fatalf("unexpected stats: %+v", got)
		}
		if got.ImmediateErrors == nil || *got.ImmediateErrors != immediate {
			t.Fatalf("immediate errors = %v, want %d", got.ImmediateErrors, immediate)
		}
	}
}

func TestReadConnectStatsPropagatesErrors(t *testing.T) {
	failure := errors.New("lookup failed")
	ok := fakeConnectLatencyBucketMap{}
	bad := fakeConnectLatencyBucketMap{err: failure}
	for _, tt := range []struct {
		buckets, failed, immediate fakeConnectLatencyBucketMap
		message                    string
	}{
		{bad, ok, ok, "latency bucket 0"},
		{ok, bad, ok, "closed before establishment"},
		{ok, ok, bad, "immediate errors"},
	} {
		_, err := readConnectStats(tt.buckets, tt.failed, tt.immediate)
		if !errors.Is(err, failure) || !strings.Contains(err.Error(), tt.message) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
}

func TestConnectReturnProbeBindings(t *testing.T) {
	spec, err := loadTcpConnect()
	if err != nil {
		t.Fatal(err)
	}
	for name, section := range map[string]string{
		"tcp_v4_connect_return": "kretprobe/tcp_v4_connect",
		"tcp_v6_connect_return": "kretprobe/tcp_v6_connect",
	} {
		program := spec.Programs[name]
		if program == nil || program.SectionName != section {
			t.Fatalf("unexpected program %s: %+v", name, program)
		}
	}
	counter := spec.Maps["tcp_connect_failed_immediate"]
	if counter == nil || counter.MaxEntries != 1 || counter.KeySize != 4 || counter.ValueSize != 8 {
		t.Fatalf("unexpected immediate-error map: %+v", counter)
	}
}

func TestConnectFailedMapHasOneCounter(t *testing.T) {
	spec, err := loadTcpConnect()
	if err != nil {
		t.Fatal(err)
	}
	m := spec.Maps["tcp_connect_failed"]
	if m == nil || m.MaxEntries != 1 || m.KeySize != 4 || m.ValueSize != 8 {
		t.Fatalf("unexpected failed map: %+v", m)
	}
}

func TestReadConnectLatencyBuckets(t *testing.T) {
	bucketMap := fakeConnectLatencyBucketMap{
		values: map[uint32]uint64{
			0: 3,
			1: 5,
			2: 8,
			3: 13,
			4: 21,
			5: 34,
			6: 55,
		},
	}

	got, err := readConnectLatencyBuckets(bucketMap)
	if err != nil {
		t.Fatal(err)
	}

	want := []uint64{3, 5, 8, 13, 21, 34, 55}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("buckets = %+v, want %+v", got, want)
	}
}

func TestReadConnectLatencyBucketsReportsLookupError(t *testing.T) {
	bucketMap := fakeConnectLatencyBucketMap{
		values: map[uint32]uint64{
			0: 3,
			1: 5,
		},
		errAt: 2,
		err:   errors.New("lookup failed"),
	}

	_, err := readConnectLatencyBuckets(bucketMap)
	if err == nil {
		t.Fatal("readConnectLatencyBuckets succeeded, want error")
	}
	for _, want := range []string{"read TCP connect latency bucket 2", "lookup failed"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want substring %q", err, want)
		}
	}
}

type fakeConnectLatencyBucketMap struct {
	values map[uint32]uint64
	errAt  uint32
	err    error
}

func (m fakeConnectLatencyBucketMap) Lookup(key, valueOut interface{}) error {
	keyPtr, ok := key.(*uint32)
	if !ok {
		return errors.New("unexpected key type")
	}
	valuePtr, ok := valueOut.(*uint64)
	if !ok {
		return errors.New("unexpected value type")
	}
	if m.err != nil && *keyPtr == m.errAt {
		return m.err
	}
	*valuePtr = m.values[*keyPtr]
	return nil
}
