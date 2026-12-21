package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestEBPFConnectJSONAvailability(t *testing.T) {
	for _, present := range []bool{false, true} {
		stats := EBPFStats{}
		if present {
			closed := uint64(12)
			stats.TCPConnect = &EBPFConnectStats{ClosedBeforeEstablished: &closed, LatencyBuckets: []uint64{0, 1, 0, 2, 0, 3, 0}}
		}
		r := Recording{Version: FormatVersion, Samples: []Sample{{EBPF: &stats}}}
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "\"tcp_connect\"") != present {
			t.Fatalf("wrong availability: %s", data)
		}
		var got Recording
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got.Samples[0].EBPF, &stats) {
			t.Fatalf("round trip mismatch: %s", data)
		}
	}
}

func TestClosedBeforeEstablishedJSONAvailability(t *testing.T) {
	for _, tt := range []struct {
		name    string
		raw     string
		present bool
		want    uint64
	}{
		{"legacy histogram", `{"latency_buckets":[1,0,0,0,0,0,0]}`, false, 0},
		{"null counter", `{"closed_before_established":null}`, false, 0},
		{"measured zero", `{"closed_before_established":0}`, true, 0},
		{"positive count", `{"closed_before_established":12}`, true, 12},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stats EBPFConnectStats
			if err := json.Unmarshal([]byte(tt.raw), &stats); err != nil {
				t.Fatal(err)
			}
			if (stats.ClosedBeforeEstablished != nil) != tt.present {
				t.Fatalf("wrong availability: %+v", stats)
			}
			if tt.present && *stats.ClosedBeforeEstablished != tt.want {
				t.Fatalf("got %d, want %d", *stats.ClosedBeforeEstablished, tt.want)
			}
			data, err := json.Marshal(stats)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), `"closed_before_established"`) != tt.present {
				t.Fatalf("wrong serialized availability: %s", data)
			}
			var decoded EBPFConnectStats
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(decoded, stats) {
				t.Fatalf("round trip mismatch: %s", data)
			}
		})
	}
}

func TestImmediateErrorsJSONAvailability(t *testing.T) {
	for _, tt := range []struct {
		raw     string
		present bool
		want    uint64
	}{
		{`{"latency_buckets":[1,0,0,0,0,0,0],"closed_before_established":5}`, false, 0},
		{`{"immediate_errors":null}`, false, 0},
		{`{"immediate_errors":0}`, true, 0},
		{`{"immediate_errors":12}`, true, 12},
		{`{"immediate_errors":1099511627776}`, true, 1 << 40},
	} {
		t.Run(tt.raw, func(t *testing.T) {
			var stats EBPFConnectStats
			if err := json.Unmarshal([]byte(tt.raw), &stats); err != nil {
				t.Fatal(err)
			}
			if (stats.ImmediateErrors != nil) != tt.present {
				t.Fatalf("wrong availability: %+v", stats)
			}
			if tt.present && *stats.ImmediateErrors != tt.want {
				t.Fatalf("got %d, want %d", *stats.ImmediateErrors, tt.want)
			}
			data, err := json.Marshal(stats)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), `"immediate_errors"`) != tt.present {
				t.Fatalf("wrong JSON availability: %s", data)
			}
			var got EBPFConnectStats
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, stats) {
				t.Fatalf("round trip mismatch: %s", data)
			}
		})
	}
}

func TestCollectorManifestJSONOmitsEmptyFailureReason(t *testing.T) {
	manifest := CollectorManifest{
		CollectorName:   "proc_tcp",
		Status:          CollectorEnabled,
		VisibilityScope: "host-wide TCP counters",
	}

	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "failure_reason") {
		t.Fatalf("empty failure reason was serialized: %s", data)
	}
}

func TestCollectorManifestJSONRoundTrip(t *testing.T) {
	want := CollectorManifest{
		CollectorName:   "ebpf_tcp_retransmit",
		Status:          CollectorUnavailable,
		VisibilityScope: "host-wide TCP retransmission events",
		FailureReason:   "permission denied",
	}

	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got CollectorManifest
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got, want)
	}
}

func TestEBPFStatsJSONIncludesRetransmitFlows(t *testing.T) {
	want := EBPFStats{
		TCPRetransmitEvents:         9,
		TCPRetransmitFlowCount:      2,
		TCPRetransmitFlowsTruncated: true,
		TCPRetransmitFlows: []TCPRetransmitFlow{
			{
				SourceAddress:      "127.0.0.1",
				DestinationAddress: "127.0.0.2",
				SourcePort:         43210,
				DestinationPort:    8080,
				Retransmits:        3,
				Protocol:           "tcp4",
			},
		},
	}

	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"tcp_retransmit_events",
		"tcp_retransmit_flow_count",
		"tcp_retransmit_flows",
		"tcp_retransmit_flows_truncated",
		"source_address",
		"destination_address",
		"source_port",
		"destination_port",
		"retransmits",
		"protocol",
	} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("serialized eBPF stats missing %q: %s", field, data)
		}
	}

	var got EBPFStats
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.TCPRetransmitEvents != want.TCPRetransmitEvents ||
		got.TCPRetransmitFlowCount != want.TCPRetransmitFlowCount ||
		got.TCPRetransmitFlowsTruncated != want.TCPRetransmitFlowsTruncated ||
		len(got.TCPRetransmitFlows) != 1 ||
		got.TCPRetransmitFlows[0] != want.TCPRetransmitFlows[0] {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got, want)
	}
}

func TestEBPFStatsJSONIncludesFeatureErrors(t *testing.T) {
	want := EBPFStats{
		TCPRetransmitEvents: 9,
		FeatureErrors: []EBPFFeatureError{
			{Name: EBPFFeatureTCPRetransmitIPv4Flows, Error: "iterate tcp retransmit flow map: permission denied"},
		},
	}

	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"tcp_retransmit_events",
		"feature_errors",
		"tcp_retransmit_ipv4_flows",
		"iterate tcp retransmit flow map: permission denied",
	} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("serialized eBPF stats missing %q: %s", field, data)
		}
	}

	var got EBPFStats
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.TCPRetransmitEvents != want.TCPRetransmitEvents ||
		len(got.FeatureErrors) != 1 ||
		got.FeatureErrors[0] != want.FeatureErrors[0] {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got, want)
	}
}

func TestEBPFStatsJSONIncludesRetransmitFlowsOmittedReason(t *testing.T) {
	want := EBPFStats{
		TCPRetransmitEvents:             9,
		TCPRetransmitFlowCount:          12,
		TCPRetransmitFlowsTruncated:     true,
		TCPRetransmitFlowsOmittedReason: "recording eBPF flow sample budget exhausted",
	}

	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"tcp_retransmit_events",
		"tcp_retransmit_flow_count",
		"tcp_retransmit_flows_truncated",
		"tcp_retransmit_flows_omitted_reason",
		"recording eBPF flow sample budget exhausted",
	} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("serialized eBPF stats missing %q: %s", field, data)
		}
	}

	var got EBPFStats
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.TCPRetransmitEvents != want.TCPRetransmitEvents ||
		got.TCPRetransmitFlowCount != want.TCPRetransmitFlowCount ||
		got.TCPRetransmitFlowsTruncated != want.TCPRetransmitFlowsTruncated ||
		got.TCPRetransmitFlowsOmittedReason != want.TCPRetransmitFlowsOmittedReason {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got, want)
	}
}

func TestSampleJSONIncludesTCPSocketStats(t *testing.T) {
	want := Sample{
		TCPSockets: &TCPSocketStats{
			Sockets:            3,
			Established:        2,
			TXQueue:            17,
			RXQueue:            32,
			MaxTXQueue:         16,
			MaxRXQueue:         32,
			NonZeroTXSockets:   2,
			NonZeroRXSockets:   1,
			TopQueuesTruncated: true,
			SocketQueueCount:   2,
			TopQueues: []TCPSocketQueue{
				{
					Protocol:      "tcp4",
					LocalAddress:  "127.0.0.1",
					LocalPort:     8080,
					RemoteAddress: "127.0.0.2",
					RemotePort:    50000,
					State:         "01",
					TXQueue:       17,
					RXQueue:       32,
				},
			},
		},
	}

	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"tcp_sockets",
		"sockets",
		"established",
		"tx_queue",
		"rx_queue",
		"max_tx_queue",
		"max_rx_queue",
		"nonzero_tx_sockets",
		"nonzero_rx_sockets",
		"top_queues",
		"top_queues_truncated",
		"socket_queue_count",
		"local_address",
		"remote_address",
		"local_port",
		"remote_port",
	} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("serialized sample missing %q: %s", field, data)
		}
	}

	var got Sample
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.TCPSockets, want.TCPSockets) {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got.TCPSockets, want.TCPSockets)
	}
}

func TestSampleJSONIncludesProcessStats(t *testing.T) {
	want := Sample{
		Process: &ProcessStats{
			PID:               123,
			RuntimeNanos:      100,
			RunqueueWaitNanos: 200,
			Timeslices:        3,
		},
	}

	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"process",
		"pid",
		"runtime_ns",
		"runqueue_wait_ns",
		"timeslices",
	} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("serialized sample missing %q: %s", field, data)
		}
	}

	var got Sample
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Process == nil || *got.Process != *want.Process {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got.Process, want.Process)
	}
}

func TestEBPFFeatureStatusJSONOmitsEmptyReason(t *testing.T) {
	feature := EBPFFeatureStatus{
		Name:            EBPFFeatureTCPRetransmitEvents,
		Status:          CollectorEnabled,
		VisibilityScope: "host-wide TCP retransmission events",
	}

	data, err := json.Marshal(feature)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "reason") {
		t.Fatalf("empty feature reason was serialized: %s", data)
	}
	if !strings.Contains(string(data), `"status":"enabled"`) {
		t.Fatalf("feature status was not serialized as collector status: %s", data)
	}
}

func TestRecordingJSONIncludesEBPFFeatures(t *testing.T) {
	recording := Recording{
		Version: FormatVersion,
		EBPFFeatures: []EBPFFeatureStatus{
			{
				Name:            EBPFFeatureTCPRetransmitIPv4Flows,
				Status:          CollectorUnavailable,
				VisibilityScope: "bounded IPv4 TCP retransmission flow counters",
				Reason:          "permission denied",
			},
		},
	}

	data, err := json.Marshal(recording)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"ebpf_features",
		"tcp_retransmit_ipv4_flows",
		"unavailable",
		"permission denied",
	} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("serialized recording missing %q: %s", field, data)
		}
	}

	var got Recording
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.EBPFFeatures) != 1 || got.EBPFFeatures[0] != recording.EBPFFeatures[0] {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got.EBPFFeatures, recording.EBPFFeatures)
	}
}

func TestSampleJSONIncludesTCPInfoStats(t *testing.T) {
	want := Sample{
		TCPInfo: &TCPInfoStats{
			Count:     2,
			Truncated: true,
			Sockets: []TCPInfoSocket{
				{
					Protocol:       "tcp4",
					LocalAddress:   "127.0.0.1",
					LocalPort:      8080,
					RemoteAddress:  "127.0.0.1",
					RemotePort:     50000,
					State:          "ESTAB",
					RTTMillis:      0.5,
					RTTVarMillis:   0.1,
					CongestionWnd:  10,
					BytesAcked:     123,
					BytesReceived:  456,
					Retransmission: "0/3",
				},
			},
		},
	}

	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"tcp_info",
		"rtt_ms",
		"rtt_var_ms",
		"cwnd",
		"bytes_acked",
		"bytes_received",
		"retrans",
	} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("serialized sample missing %q: %s", field, data)
		}
	}

	var got Sample
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.TCPInfo, want.TCPInfo) {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got.TCPInfo, want.TCPInfo)
	}
}

func TestSampleJSONOmitsAbsentTCPInfoStats(t *testing.T) {
	data, err := json.Marshal(Sample{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "tcp_info") {
		t.Fatalf("absent TCP info was serialized: %s", data)
	}
}
