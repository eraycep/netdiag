package analysis

import (
	"strings"
	"testing"
	"time"

	"github.com/eraycep/netdiag/internal/model"
)

func TestCompareFindingsVisibilityAndKeyDeltas(t *testing.T) {
	baseline := comparisonRecording(0, 0, model.CollectorEnabled)
	incident := comparisonRecording(694, 882, model.CollectorEnabled)
	incident.Collectors = append(incident.Collectors, model.CollectorManifest{CollectorName: "proc_cpu", Status: model.CollectorEnabled})

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	if len(comparison.VisibilityDifferences) != 1 {
		t.Fatalf("visibility differences = %+v, want one", comparison.VisibilityDifferences)
	}
	diff := comparison.VisibilityDifferences[0]
	if diff.Collector != "proc_cpu" || diff.Baseline != model.CollectorUnavailable || diff.Incident != model.CollectorEnabled {
		t.Fatalf("unexpected visibility diff: %+v", diff)
	}

	incidentOnly := findingSummaries(comparison.IncidentOnlyFindings)
	for _, want := range []string{
		"TCP retransmissions were elevated during the capture",
		"The selected interface qdisc recorded drops or overlimits",
	} {
		if !containsString(incidentOnly, want) {
			t.Fatalf("incident-only findings = %+v, missing %q", incidentOnly, want)
		}
	}
	if len(comparison.SharedFindings) != 0 {
		t.Fatalf("shared findings = %+v, want none", comparison.SharedFindings)
	}
	if len(comparison.BaselineOnlyFindings) != 0 {
		t.Fatalf("baseline-only findings = %+v, want none", comparison.BaselineOnlyFindings)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	for _, want := range []string{
		"Comparison: baseline.json -> incident.json",
		"- proc_cpu: unavailable -> enabled",
		"- TCP retransmits: 0/1000 outbound segments (0.00%) -> 694/1000 outbound segments (69.40%)",
		"- qdisc drops: 0 -> 882",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
		}
	}
}

func TestCompareTCPDeltaDisplayHandlesZeroOutboundSegments(t *testing.T) {
	now := time.Now()
	r := model.Recording{Version: model.FormatVersion, Samples: []model.Sample{
		{Timestamp: now, ElapsedNanos: int64(time.Second), TCP: &model.TCPStats{Retransmits: 1}},
		{Timestamp: now.Add(time.Second), ElapsedNanos: int64(2 * time.Second), TCP: &model.TCPStats{Retransmits: 3}},
	}}

	if got, want := tcpRetransmitDeltaDisplay(measureInterval(r).tcp), "2/0 outbound segments (rate unavailable)"; got != want {
		t.Fatalf("display = %q, want %q", got, want)
	}
}

func TestCompareReportsReceiveCPUSignalChanges(t *testing.T) {
	baseline := receiveCPUComparisonRecording(
		[]model.SoftIRQCPUStats{{CPU: 0, NetRX: 100}, {CPU: 1, NetRX: 100}},
		[]model.SoftIRQCPUStats{{CPU: 0, NetRX: 200}, {CPU: 1, NetRX: 1000}},
		[]model.CPUTimeStats{cpuTime(0, 100, 900), cpuTime(1, 100, 900)},
		[]model.CPUTimeStats{cpuTime(0, 200, 1800), cpuTime(1, 600, 1400)},
	)
	incident := receiveCPUComparisonRecording(
		[]model.SoftIRQCPUStats{{CPU: 0, NetRX: 100}, {CPU: 1, NetRX: 100}},
		[]model.SoftIRQCPUStats{{CPU: 0, NetRX: 200}, {CPU: 1, NetRX: 2000}},
		[]model.CPUTimeStats{cpuTime(0, 100, 900), cpuTime(1, 100, 900)},
		[]model.CPUTimeStats{cpuTime(0, 200, 1800), cpuTime(1, 900, 1100)},
	)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	for _, want := range []string{
		"- top NET_RX softirq CPU: CPU1 90.0% of 1000 -> CPU1 95.0% of 2000",
		"- top NET_RX CPU busy: CPU1 50.0% -> CPU1 80.0%",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
		}
	}
}

func TestCompareReportsTCPReceiveQueueSignalChanges(t *testing.T) {
	baseline := tcpSocketQueueComparisonRecording(0, 0, 0, 0)
	incident := tcpSocketQueueComparisonRecording(71680, 2, 0, 0)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- TCP receive queue: 0 B, 0 sockets non-zero -> 71680 B, 2 sockets non-zero"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsTCPTransmitQueueSignalChanges(t *testing.T) {
	baseline := tcpSocketQueueComparisonRecording(0, 0, 0, 0)
	incident := tcpSocketQueueComparisonRecording(0, 0, 32768, 1)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- TCP transmit queue: 0 B, 0 sockets non-zero -> 32768 B, 1 sockets non-zero"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsHighestTCPRTTSignalChange(t *testing.T) {
	baseline := tcpInfoRTTComparisonRecording(12.3)
	incident := tcpInfoRTTComparisonRecording(123.4)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- highest TCP RTT: 12.3 ms -> 123.4 ms"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareOmitsHighestTCPRTTWhenUnavailable(t *testing.T) {
	baseline := tcpSocketQueueComparisonRecording(0, 0, 0, 0)
	incident := tcpSocketQueueComparisonRecording(0, 0, 0, 0)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	if strings.Contains(rendered, "highest TCP RTT") {
		t.Fatalf("rendered comparison unexpectedly included TCP RTT:\n%s", rendered)
	}
}

func TestCompareReportsIncidentOnlyTopTCPSocketQueue(t *testing.T) {
	baseline := tcpSocketTopQueueComparisonRecording(nil, false, 0)
	incident := tcpSocketTopQueueComparisonRecording([]model.TCPSocketQueue{
		{
			Protocol:      "tcp4",
			LocalAddress:  "127.0.0.1",
			LocalPort:     8080,
			RemoteAddress: "127.0.0.1",
			RemotePort:    50000,
			State:         "01",
			RXQueue:       49152,
		},
	}, false, 1)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- top TCP socket queues: none -> tcp4 127.0.0.1:8080 -> 127.0.0.1:50000 state 01 rx=49152B tx=0B"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsSharedTopTCPSocketQueueDelta(t *testing.T) {
	baseline := tcpSocketTopQueueComparisonRecording([]model.TCPSocketQueue{
		{
			Protocol:      "tcp4",
			LocalAddress:  "127.0.0.1",
			LocalPort:     8080,
			RemoteAddress: "127.0.0.1",
			RemotePort:    50000,
			State:         "01",
			RXQueue:       1024,
			TXQueue:       2048,
		},
	}, false, 1)
	incident := tcpSocketTopQueueComparisonRecording([]model.TCPSocketQueue{
		{
			Protocol:      "tcp4",
			LocalAddress:  "127.0.0.1",
			LocalPort:     8080,
			RemoteAddress: "127.0.0.1",
			RemotePort:    50000,
			State:         "01",
			RXQueue:       8192,
			TXQueue:       4096,
		},
	}, false, 1)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- top TCP socket queues: tcp4 127.0.0.1:8080 -> 127.0.0.1:50000 state 01 rx=1024B tx=2048B -> tcp4 127.0.0.1:8080 -> 127.0.0.1:50000 state 01 rx=8192B tx=4096B"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsTopTCPSocketQueueTruncation(t *testing.T) {
	baseline := tcpSocketTopQueueComparisonRecording(nil, false, 0)
	incident := tcpSocketTopQueueComparisonRecording([]model.TCPSocketQueue{
		{Protocol: "tcp4", LocalAddress: "127.0.0.1", LocalPort: 8080, RemoteAddress: "127.0.0.1", RemotePort: 50000, State: "01", RXQueue: 4096},
		{Protocol: "tcp4", LocalAddress: "127.0.0.1", LocalPort: 8081, RemoteAddress: "127.0.0.1", RemotePort: 50001, State: "01", RXQueue: 2048},
	}, true, 12)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "incident TCP socket queue list truncated: showing 2 of 12 sockets with queued bytes"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsProcessSchedstatSignalChanges(t *testing.T) {
	baseline := processComparisonRecording(&model.ProcessStats{
		RuntimeNanos:      1000000,
		RunqueueWaitNanos: 200000,
		Timeslices:        10,
	})
	incident := processComparisonRecording(&model.ProcessStats{
		RuntimeNanos:      2500000,
		RunqueueWaitNanos: 1800000,
		Timeslices:        25,
	})

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	for _, want := range []string{
		"- process runtime: 900000 ns -> 2400000 ns",
		"- process runqueue wait: 150000 ns -> 1750000 ns",
		"- process timeslices: 8 -> 23",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
		}
	}
}

func TestCompareReportsProcessSchedstatUnavailable(t *testing.T) {
	baseline := processComparisonRecording(nil)
	incident := processComparisonRecording(nil)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- process runtime: unavailable -> unavailable"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsIncidentOnlyRetransmitFlow(t *testing.T) {
	baseline := comparisonFlowRecording(nil, false, 0)
	incident := comparisonFlowRecording([]model.TCPRetransmitFlow{
		{
			SourceAddress:      "127.0.0.1",
			DestinationAddress: "127.0.0.1",
			SourcePort:         43946,
			DestinationPort:    40981,
			Retransmits:        4,
		},
	}, false, 1)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- top eBPF retransmit flows: none -> 127.0.0.1:43946 -> 127.0.0.1:40981 had 4 retransmits"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsSharedRetransmitFlowDelta(t *testing.T) {
	baseline := comparisonFlowRecording([]model.TCPRetransmitFlow{
		{
			SourceAddress:      "10.0.0.2",
			DestinationAddress: "10.0.0.1",
			SourcePort:         53000,
			DestinationPort:    443,
			Retransmits:        1,
		},
	}, false, 1)
	incident := comparisonFlowRecording([]model.TCPRetransmitFlow{
		{
			SourceAddress:      "10.0.0.2",
			DestinationAddress: "10.0.0.1",
			SourcePort:         53000,
			DestinationPort:    443,
			Retransmits:        7,
		},
	}, false, 1)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- top eBPF retransmit flows: 10.0.0.2:53000 -> 10.0.0.1:443 had 1 retransmits -> 10.0.0.2:53000 -> 10.0.0.1:443 had 7 retransmits"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsIPv6RetransmitFlowDelta(t *testing.T) {
	baseline := comparisonFlowRecording(nil, false, 0)
	incident := comparisonFlowRecording([]model.TCPRetransmitFlow{
		{
			Protocol:           "tcp6",
			SourceAddress:      "2001:db8::1",
			DestinationAddress: "2001:db8::2",
			SourcePort:         53000,
			DestinationPort:    443,
			Retransmits:        7,
		},
	}, false, 1)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- top eBPF retransmit flows: none -> IPv6 [2001:db8::1]:53000 -> [2001:db8::2]:443 had 7 retransmits"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsRetransmitFlowTruncation(t *testing.T) {
	baseline := comparisonFlowRecording(nil, false, 0)
	incident := comparisonFlowRecording([]model.TCPRetransmitFlow{
		{SourceAddress: "10.0.0.2", DestinationAddress: "10.0.0.1", SourcePort: 53000, DestinationPort: 443, Retransmits: 7},
		{SourceAddress: "10.0.0.3", DestinationAddress: "10.0.0.1", SourcePort: 53001, DestinationPort: 443, Retransmits: 5},
		{SourceAddress: "10.0.0.4", DestinationAddress: "10.0.0.1", SourcePort: 53002, DestinationPort: 443, Retransmits: 3},
	}, true, 128)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "incident eBPF flow list truncated: showing 3 of 128 observed flow entries"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsRetransmitFlowOmissionReason(t *testing.T) {
	baseline := comparisonFlowRecording(nil, false, 0)
	incident := comparisonFlowRecording(nil, true, 12)
	incident.Samples[len(incident.Samples)-1].EBPF.TCPRetransmitFlowsOmittedReason = "recording eBPF flow sample budget exhausted"

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	for _, want := range []string{
		"incident eBPF flow list truncated: showing 0 of 12 observed flow entries",
		"incident eBPF flow details omitted: recording eBPF flow sample budget exhausted",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
		}
	}
}

func TestCompareRetransmitFlowDisplayUnavailableAndNone(t *testing.T) {
	baseline := comparisonNoEBPFRecording()
	incident := comparisonFlowRecording(nil, false, 0)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- top eBPF retransmit flows: unavailable -> none"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsIncidentOnlyEBPFFeatureErrors(t *testing.T) {
	baseline := comparisonFeatureErrorRecording(nil)
	incident := comparisonFeatureErrorRecording([]model.EBPFFeatureError{
		{Name: model.EBPFFeatureTCPRetransmitIPv4Flows, Error: "iterate tcp retransmit flow map: permission denied"},
	})

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- eBPF feature errors: none -> tcp_retransmit_ipv4_flows: iterate tcp retransmit flow map: permission denied"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareReportsBothSideEBPFFeatureErrors(t *testing.T) {
	baseline := comparisonFeatureErrorRecording([]model.EBPFFeatureError{
		{Name: model.EBPFFeatureTCPRetransmitIPv4Flows, Error: "baseline map read failed"},
	})
	incident := comparisonFeatureErrorRecording([]model.EBPFFeatureError{
		{Name: model.EBPFFeatureTCPRetransmitIPv4Flows, Error: "incident map read failed"},
	})

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	want := "- eBPF feature errors: tcp_retransmit_ipv4_flows: baseline map read failed -> tcp_retransmit_ipv4_flows: incident map read failed"
	if !strings.Contains(rendered, want) {
		t.Fatalf("rendered comparison missing %q:\n%s", want, rendered)
	}
}

func TestCompareOmitsEBPFFeatureErrorsWhenBothSidesClean(t *testing.T) {
	baseline := comparisonFeatureErrorRecording(nil)
	incident := comparisonFeatureErrorRecording(nil)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	rendered := RenderComparison("baseline.json", "incident.json", comparison)
	if strings.Contains(rendered, "eBPF feature errors") {
		t.Fatalf("rendered comparison unexpectedly included eBPF feature errors:\n%s", rendered)
	}
}

func TestReceiveCPUDeltaDisplayHandlesMissingCPUStats(t *testing.T) {
	r := receiveCPUComparisonRecording(
		[]model.SoftIRQCPUStats{{CPU: 0, NetRX: 100}, {CPU: 1, NetRX: 100}},
		[]model.SoftIRQCPUStats{{CPU: 0, NetRX: 200}, {CPU: 1, NetRX: 1000}},
		nil,
		nil,
	)

	got := receiveCPUDeltaDisplay(measureInterval(r).receive)
	if got.softirq != "CPU1 90.0% of 1000" {
		t.Fatalf("softirq display = %q, want CPU1 90.0%% of 1000", got.softirq)
	}
	if got.busy != "unavailable" {
		t.Fatalf("busy display = %q, want unavailable", got.busy)
	}
}

func TestCompareClassifiesSharedAndBaselineOnlyFindings(t *testing.T) {
	baseline := comparisonRecording(100, 10, model.CollectorEnabled)
	incident := comparisonRecording(200, 0, model.CollectorEnabled)

	comparison, err := Compare(baseline, incident)
	if err != nil {
		t.Fatal(err)
	}

	shared := findingSummaries(comparison.SharedFindings)
	if !containsString(shared, "TCP retransmissions were elevated during the capture") {
		t.Fatalf("shared findings = %+v, want retransmission finding", shared)
	}

	baselineOnly := findingSummaries(comparison.BaselineOnlyFindings)
	if !containsString(baselineOnly, "The selected interface qdisc recorded drops or overlimits") {
		t.Fatalf("baseline-only findings = %+v, want qdisc finding", baselineOnly)
	}
}

func receiveCPUComparisonRecording(firstSoftIRQ, lastSoftIRQ []model.SoftIRQCPUStats, firstCPU, lastCPU []model.CPUTimeStats) model.Recording {
	now := time.Now()
	return model.Recording{Version: model.FormatVersion, Samples: []model.Sample{
		{
			Timestamp:    now,
			ElapsedNanos: int64(time.Second),
			SoftIRQ:      model.SoftIRQStats{CPUs: firstSoftIRQ},
			CPU:          model.CPUStats{CPUs: firstCPU},
		},
		{
			Timestamp:    now.Add(time.Second),
			ElapsedNanos: int64(2 * time.Second),
			SoftIRQ:      model.SoftIRQStats{CPUs: lastSoftIRQ},
			CPU:          model.CPUStats{CPUs: lastCPU},
		},
	}}
}

func tcpSocketQueueComparisonRecording(rxQueue, nonZeroRXSockets, txQueue, nonZeroTXSockets uint64) model.Recording {
	now := time.Now()
	return model.Recording{Version: model.FormatVersion, Samples: []model.Sample{
		{Timestamp: now, ElapsedNanos: int64(time.Second), TCPSockets: &model.TCPSocketStats{}},
		{
			Timestamp:    now.Add(time.Second),
			ElapsedNanos: int64(2 * time.Second),
			TCPSockets: &model.TCPSocketStats{
				RXQueue:          rxQueue,
				NonZeroRXSockets: nonZeroRXSockets,
				TXQueue:          txQueue,
				NonZeroTXSockets: nonZeroTXSockets,
			},
		},
	}}
}

func processComparisonRecording(process *model.ProcessStats) model.Recording {
	now := time.Now()
	return model.Recording{Version: model.FormatVersion, Samples: []model.Sample{
		{Timestamp: now, ElapsedNanos: int64(time.Second), Process: &model.ProcessStats{RuntimeNanos: 100000, RunqueueWaitNanos: 50000, Timeslices: 2}},
		{
			Timestamp:    now.Add(time.Second),
			ElapsedNanos: int64(2 * time.Second),
			Process:      process,
		},
	}}
}

func tcpInfoRTTComparisonRecording(rtts ...float64) model.Recording {
	now := time.Now()
	samples := []model.Sample{
		{Timestamp: now, ElapsedNanos: int64(time.Second), TCPInfo: &model.TCPInfoStats{}},
		{Timestamp: now.Add(time.Second), ElapsedNanos: int64(2 * time.Second), TCPInfo: &model.TCPInfoStats{}},
	}
	for _, rtt := range rtts {
		samples[1].TCPInfo.Sockets = append(samples[1].TCPInfo.Sockets, model.TCPInfoSocket{
			Protocol:      "tcp4",
			LocalAddress:  "10.0.0.1",
			LocalPort:     50000,
			RemoteAddress: "10.0.0.2",
			RemotePort:    443,
			State:         "ESTAB",
			RTTMillis:     rtt,
		})
	}
	return model.Recording{Version: model.FormatVersion, Samples: samples}
}

func tcpSocketTopQueueComparisonRecording(topQueues []model.TCPSocketQueue, truncated bool, queueCount int) model.Recording {
	now := time.Now()
	return model.Recording{Version: model.FormatVersion, Samples: []model.Sample{
		{Timestamp: now, ElapsedNanos: int64(time.Second), TCPSockets: &model.TCPSocketStats{}},
		{
			Timestamp:    now.Add(time.Second),
			ElapsedNanos: int64(2 * time.Second),
			TCPSockets: &model.TCPSocketStats{
				TopQueues:          topQueues,
				TopQueuesTruncated: truncated,
				SocketQueueCount:   queueCount,
			},
		},
	}}
}

func comparisonFlowRecording(flows []model.TCPRetransmitFlow, truncated bool, flowCount int) model.Recording {
	now := time.Now()
	return model.Recording{Version: model.FormatVersion, Samples: []model.Sample{
		{
			Timestamp:    now,
			ElapsedNanos: int64(time.Second),
			EBPF:         &model.EBPFStats{},
		},
		{
			Timestamp:    now.Add(time.Second),
			ElapsedNanos: int64(2 * time.Second),
			EBPF: &model.EBPFStats{
				TCPRetransmitFlows:          flows,
				TCPRetransmitFlowsTruncated: truncated,
				TCPRetransmitFlowCount:      flowCount,
			},
		},
	}}
}

func comparisonNoEBPFRecording() model.Recording {
	now := time.Now()
	return model.Recording{Version: model.FormatVersion, Samples: []model.Sample{
		{Timestamp: now, ElapsedNanos: int64(time.Second)},
		{Timestamp: now.Add(time.Second), ElapsedNanos: int64(2 * time.Second)},
	}}
}

func comparisonFeatureErrorRecording(featureErrors []model.EBPFFeatureError) model.Recording {
	now := time.Now()
	return model.Recording{Version: model.FormatVersion, Samples: []model.Sample{
		{
			Timestamp:    now,
			ElapsedNanos: int64(time.Second),
			EBPF:         &model.EBPFStats{},
		},
		{
			Timestamp:    now.Add(time.Second),
			ElapsedNanos: int64(2 * time.Second),
			EBPF:         &model.EBPFStats{FeatureErrors: featureErrors},
		},
	}}
}

func comparisonRecording(retransDelta, qdiscDropDelta uint64, qdiscStatus model.CollectorStatus) model.Recording {
	now := time.Now()
	return model.Recording{
		Version: model.FormatVersion,
		Collectors: []model.CollectorManifest{
			{CollectorName: "proc_tcp", Status: model.CollectorEnabled},
			{CollectorName: "tc_qdisc", Status: qdiscStatus},
		},
		Samples: []model.Sample{
			{
				Timestamp:    now,
				ElapsedNanos: int64(time.Second),
				TCP:          &model.TCPStats{OutSegments: 1000, Retransmits: 10},
				Qdisc: model.QdiscStats{Qdiscs: []model.QdiscLineStats{
					{Interface: "eth0", Kind: "netem", Handle: "1", Parent: "root"},
				}},
			},
			{
				Timestamp:    now.Add(time.Second),
				ElapsedNanos: int64(2 * time.Second),
				TCP:          &model.TCPStats{OutSegments: 2000, Retransmits: 10 + retransDelta},
				Qdisc: model.QdiscStats{Qdiscs: []model.QdiscLineStats{
					{Interface: "eth0", Kind: "netem", Handle: "1", Parent: "root", Drops: qdiscDropDelta},
				}},
			},
		},
	}
}

func findingSummaries(findings []Finding) []string {
	summaries := make([]string, len(findings))
	for i, finding := range findings {
		summaries[i] = finding.Summary
	}
	return summaries
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestProcessDeltaUnavailableAcrossDiscontinuity(t *testing.T) {
	for name, middle := range map[string]*model.ProcessStats{
		"gap":         nil,
		"changed pid": {PID: 42, Timeslices: 11},
		"reset":       {PID: 1, Timeslices: 9},
	} {
		t.Run(name, func(t *testing.T) {
			r := processSchedstatRecording(model.ProcessStats{PID: 1, Timeslices: 10}, model.ProcessStats{PID: 1, Timeslices: 20})
			r.Samples = []model.Sample{r.Samples[0], {Process: middle}, r.Samples[1]}
			if got := processDeltaDisplay(measureInterval(r).process); got != (processDisplay{"unavailable", "unavailable", "unavailable"}) {
				t.Fatalf("unexpected process deltas: %+v", got)
			}
		})
	}
}
