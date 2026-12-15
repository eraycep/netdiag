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
	for _, closed := range []uint64{0, 12} {
		got, err := readConnectStats(buckets, fakeConnectLatencyBucketMap{values: map[uint32]uint64{0: closed}})
		if err != nil {
			t.Fatal(err)
		}
		if got.ClosedBeforeEstablished == nil || *got.ClosedBeforeEstablished != closed || !reflect.DeepEqual(got.LatencyBuckets, []uint64{5, 0, 0, 0, 0, 0, 2}) {
			t.Fatalf("unexpected stats: %+v", got)
		}
	}
}

func TestReadConnectStatsPropagatesErrors(t *testing.T) {
	failure := errors.New("lookup failed")
	ok := fakeConnectLatencyBucketMap{}
	bad := fakeConnectLatencyBucketMap{err: failure}
	for _, tt := range []struct {
		buckets, failed fakeConnectLatencyBucketMap
		message         string
	}{
		{bad, ok, "latency bucket 0"},
		{ok, bad, "closed before establishment"},
	} {
		_, err := readConnectStats(tt.buckets, tt.failed)
		if !errors.Is(err, failure) || !strings.Contains(err.Error(), tt.message) {
			t.Fatalf("unexpected error: %v", err)
		}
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
