package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/renameio/v2"

	"github.com/eraycep/netdiag/internal/analysis"
	"github.com/eraycep/netdiag/internal/collect"
	"github.com/eraycep/netdiag/internal/ebpfcollector"
	"github.com/eraycep/netdiag/internal/model"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "netdiag:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "record":
		return record(args[1:])
	case "analyze":
		return analyze(args[1:])
	case "compare":
		return compare(args[1:])
	case "help", "-h", "--help":
		return usage()
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() error {
	fmt.Println("usage:\n  netdiag record [options]\n  netdiag analyze <capture.json>\n  netdiag compare <baseline.json> <incident.json>")
	return nil
}

type recordingEBPFCollector interface {
	Sample(int) (model.EBPFStats, error)
	Features() []model.EBPFFeatureStatus
	Close() error
}

var newHostCollector = collect.New

var newEBPFCollector = func() (recordingEBPFCollector, error) {
	collector, err := ebpfcollector.New()
	if err != nil {
		return nil, err
	}
	return collector, nil
}

func record(args []string) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	duration := fs.Duration("duration", 30*time.Second, "capture duration")
	interval := fs.Duration("interval", time.Second, "sample interval")
	iface := fs.String("interface", "", "network interface to monitor")
	pid := fs.Int("pid", 0, "process ID to monitor with /proc/<pid>/schedstat")
	output := fs.String("output", "capture.json", "output recording")
	useEBPF := fs.Bool("ebpf", true, "collect TCP retransmissions and connect latency when permitted")
	maxSamples := fs.Int("max-samples", 3600, "maximum samples")
	maxEBPFFlows := fs.Int("max-ebpf-flows", 128, "maximum eBPF per-flow entries to store per sample")
	maxEBPFFlowSamples := fs.Int("max-ebpf-flow-samples", -1, "maximum samples that serialize eBPF per-flow entries; -1 means unlimited")
	maxTCPSocketQueues := fs.Int("max-tcp-socket-queues", 16, "maximum TCP socket queue entries to store per sample")
	useTCPInfo := fs.Bool("tcp-info", false, "collect TCP RTT and congestion details from ss -tin")
	maxTCPInfoSockets := fs.Int("max-tcp-info-sockets", 32, "maximum ss TCP info socket entries to store per sample")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
	}

	if *duration <= 0 || *interval <= 0 {
		return errors.New("duration and interval must be positive")
	}
	if *pid < 0 {
		return errors.New("pid must be non-negative")
	}

	hostname, _ := os.Hostname()
	kernel := "unknown"
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(string(data))
	}

	captureStart := time.Now()

	r := model.Recording{Version: model.FormatVersion, StartedAt: captureStart.UTC(),
		Interface: *iface, PID: *pid, Host: model.Host{Hostname: hostname, Kernel: kernel},
		Collectors: buildCollectorManifest(*iface, *pid, *useEBPF, *useTCPInfo)}
	if *useEBPF {
		r.EBPFFeatures = ebpfcollector.UnavailableFeatures("collector was not initialized")
	} else {
		r.EBPFFeatures = ebpfcollector.DisabledFeatures()
	}

	c := newHostCollector()

	if *maxSamples < 1 {
		return errors.New("max samples must be positive")
	}

	if *maxEBPFFlows < 0 {
		return errors.New("max ebpf flows must be non-negative")
	}
	if *maxEBPFFlowSamples < -1 {
		return errors.New("max ebpf flow samples must be -1 or greater")
	}

	if *maxTCPSocketQueues < 0 {
		return errors.New("max tcp socket queues must be 0 or greater")
	}
	if *maxTCPInfoSockets < 0 {
		return errors.New("max tcp info sockets must be 0 or greater")
	}

	var bpfCollector recordingEBPFCollector
	if *useEBPF {
		var err error
		bpfCollector, err = newEBPFCollector()
		if err != nil {
			if updateErr := updateCollectorStatus(r.Collectors, "ebpf_tcp_retransmit", model.CollectorUnavailable, err.Error()); updateErr != nil {
				return updateErr
			}
			if updateErr := updateCollectorStatus(r.Collectors, "ebpf_tcp_connect", model.CollectorUnavailable, err.Error()); updateErr != nil {
				return updateErr
			}
			r.EBPFFeatures = ebpfcollector.UnavailableFeatures(err.Error())
			fmt.Fprintf(os.Stderr, "netdiag: eBPF unavailable; continuing with host counters: %v\n", err)
		} else {
			r.EBPFFeatures = bpfCollector.Features()
			syncEBPFCollectorStatuses(&r)
			defer func() {
				if bpfCollector != nil {
					_ = bpfCollector.Close()
				}
			}()
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	deadline := time.NewTimer(*duration)
	defer deadline.Stop()
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	irqCollectorActive := *iface != ""
	numaMemoryActive := *iface != ""
	qdiscCollectorActive := *iface != ""
	processCollectorActive := *pid > 0
	tcpInfoCollectorActive := *useTCPInfo
	ebpfFlowBudget := newEBPFFlowSampleBudget(*maxEBPFFlowSamples)

	for {
		sample, err := c.Sample(*iface, *maxTCPSocketQueues)
		if err != nil {
			if len(r.Samples) == 0 {
				return err
			}
			// The interface can disappear during the incident being recorded.
			// Keep the samples collected before the failure.
			r.EndedAt = time.Now().UTC()
			if writeErr := writeRecording(*output, r); writeErr != nil {
				return errors.Join(err, writeErr)
			}
			return fmt.Errorf("capture stopped early; saved %d samples to %s: %w", len(r.Samples), *output, err)
		}

		if *iface != "" && len(r.Samples) == 0 {
			topology, err := c.ReadNUMATopology(*iface)
			if err != nil {
				if updateErr := updateCollectorStatus(r.Collectors, "numa_topology", model.CollectorUnavailable, err.Error()); updateErr != nil {
					return updateErr
				}
				fmt.Fprintf(os.Stderr, "netdiag: NUMA placement unavailable; continuing without it: %v\n", err)
			}
			if len(topology.Nodes) > 0 {
				r.NUMA = &topology
			}
			status, reason := model.CollectorEnabled, ""
			switch len(topology.Nodes) {
			case 0:
				status, reason = model.CollectorUnavailable, "NUMA nodes are unknown"
			case 1:
				status, reason = model.CollectorDisabled, "host has a single NUMA node"
			}
			numaMemoryActive = status == model.CollectorEnabled
			if err := updateCollectorStatus(r.Collectors, "numa_memory", status, reason); err != nil {
				return err
			}
		}

		if numaMemoryActive {
			memory, err := c.ReadNUMAMemory(r.NUMA.Nodes)
			if err != nil {
				numaMemoryActive = false
				if updateErr := updateCollectorStatus(r.Collectors, "numa_memory", model.CollectorUnavailable, err.Error()); updateErr != nil {
					return updateErr
				}
				fmt.Fprintf(os.Stderr, "netdiag: NUMA memory counters unavailable; continuing without them: %v\n", err)
			} else {
				sample.NUMAMemory = memory
			}
		}

		if irqCollectorActive {
			irq, err := c.ReadInterrupts(*iface)
			if err != nil {
				irqCollectorActive = false
				if updateErr := updateCollectorStatus(r.Collectors, "proc_interrupts", model.CollectorUnavailable, err.Error()); updateErr != nil {
					return updateErr
				}
				fmt.Fprintf(os.Stderr, "netdiag: irq unavailable; continuing without irq counters: %v\n", err)
			} else {
				sample.IRQ = irq
			}
		}

		if qdiscCollectorActive {
			qdisc, err := c.ReadQdisc(*iface)
			if err != nil {
				qdiscCollectorActive = false
				if updateErr := updateCollectorStatus(r.Collectors, "tc_qdisc", model.CollectorUnavailable, err.Error()); updateErr != nil {
					return updateErr
				}
				fmt.Fprintf(os.Stderr, "netdiag: qdisc unavailable; continuing without qdisc counters: %v\n", err)
			} else {
				sample.Qdisc = qdisc
			}
		}

		if processCollectorActive {
			process, err := c.ReadProcessSchedstat(*pid)
			if err != nil {
				processCollectorActive = false
				if updateErr := updateCollectorStatus(r.Collectors, "proc_pid_schedstat", model.CollectorUnavailable, err.Error()); updateErr != nil {
					return updateErr
				}
				fmt.Fprintf(os.Stderr, "netdiag: process schedstat unavailable; continuing without process counters: %v\n", err)
			} else {
				sample.Process = &process
			}
		}

		if tcpInfoCollectorActive {
			tcpInfo, err := c.ReadTCPInfo(*maxTCPInfoSockets)
			if err != nil {
				tcpInfoCollectorActive = false
				if updateErr := updateCollectorStatus(r.Collectors, "ss_tcp_info", model.CollectorUnavailable, err.Error()); updateErr != nil {
					return updateErr
				}
				fmt.Fprintf(os.Stderr, "netdiag: TCP info unavailable; continuing without TCP info: %v\n", err)
			} else {
				sample.TCPInfo = &tcpInfo
			}
		}

		sampledAt := time.Now()

		if bpfCollector != nil {
			sampleMaxEBPFFlows, flowsOmittedByBudget := ebpfFlowBudget.maxFlows(*maxEBPFFlows)
			stats, err := bpfCollector.Sample(sampleMaxEBPFFlows)
			if err != nil {
				fmt.Fprintf(os.Stderr, "netdiag: eBPF sampling failed; disabling collector: %v\n", err)
				if updateErr := updateCollectorStatus(r.Collectors, "ebpf_tcp_retransmit", model.CollectorUnavailable, err.Error()); updateErr != nil {
					return updateErr
				}
				r.EBPFFeatures = ebpfcollector.UnavailableFeatures(err.Error())
				syncEBPFCollectorStatuses(&r)
				_ = bpfCollector.Close()
				bpfCollector = nil
			} else {
				r.EBPFFeatures = bpfCollector.Features()
				syncEBPFCollectorStatuses(&r)
				stats = ebpfFlowBudget.apply(stats, flowsOmittedByBudget)
				sample.EBPF = &stats
			}
		}

		sample.Timestamp = sampledAt.UTC()
		sample.ElapsedNanos = sampledAt.Sub(captureStart).Nanoseconds()

		r.Samples = append(r.Samples, sample)
		if len(r.Samples) >= *maxSamples {
			if elapsed := time.Since(captureStart); elapsed < *duration {
				fmt.Fprintf(os.Stderr, "netdiag: stopped after %s of %s: reached --max-samples=%d\n", elapsed.Round(time.Millisecond), *duration, *maxSamples)
			}
			r.EndedAt = time.Now().UTC()
			return writeRecording(*output, r)
		}
		select {
		case <-deadline.C:
			r.EndedAt = time.Now().UTC()
			return writeRecording(*output, r)
		case <-ctx.Done():
			r.EndedAt = time.Now().UTC()
			return writeRecording(*output, r)
		case <-ticker.C:
		}
	}
}

type ebpfFlowSampleBudget struct {
	remaining int
	unlimited bool
}

func newEBPFFlowSampleBudget(maxSamples int) ebpfFlowSampleBudget {
	return ebpfFlowSampleBudget{
		remaining: maxSamples,
		unlimited: maxSamples < 0,
	}
}

func (b ebpfFlowSampleBudget) maxFlows(perSampleLimit int) (int, bool) {
	if perSampleLimit == 0 || b.unlimited || b.remaining > 0 {
		return perSampleLimit, false
	}
	return 0, true
}

func (b *ebpfFlowSampleBudget) apply(stats model.EBPFStats, omittedByBudget bool) model.EBPFStats {
	if omittedByBudget {
		if stats.TCPRetransmitFlowCount > 0 {
			stats.TCPRetransmitFlowsOmittedReason = "recording eBPF flow sample budget exhausted"
		}
		return stats
	}
	if !b.unlimited && len(stats.TCPRetransmitFlows) > 0 {
		b.remaining--
	}
	return stats
}

func writeRecording(path string, r model.Recording) error {
	return atomicWriteRecording(path, r)
}

func atomicWriteRecording(path string, r model.Recording) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	pending, err := renameio.NewPendingFile(path, renameio.WithStaticPermissions(0o600))
	if err != nil {
		return err
	}
	defer pending.Cleanup()

	if _, err := pending.Write(data); err != nil {
		return fmt.Errorf("write recording: %w", err)
	}
	return pending.CloseAtomicallyReplace()
}

func analyze(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: netdiag analyze <capture.json>")
	}
	r, err := readRecording(args[0])
	if err != nil {
		return err
	}
	findings, err := analysis.Analyze(r)
	if err != nil {
		return err
	}
	fmt.Print(analysis.Render(findings))
	return nil
}

func compare(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: netdiag compare <baseline.json> <incident.json>")
	}
	baseline, err := readRecording(args[0])
	if err != nil {
		return fmt.Errorf("read baseline: %w", err)
	}
	incident, err := readRecording(args[1])
	if err != nil {
		return fmt.Errorf("read incident: %w", err)
	}
	comparison, err := analysis.Compare(baseline, incident)
	if err != nil {
		return err
	}
	fmt.Print(analysis.RenderComparison(args[0], args[1], comparison))
	return nil
}

func readRecording(path string) (model.Recording, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return model.Recording{}, err
	}
	var r model.Recording
	if err := json.Unmarshal(data, &r); err != nil {
		return model.Recording{}, fmt.Errorf("decode recording: %w", err)
	}
	return r, nil
}

func buildCollectorManifest(iface string, pid int, useEBPF bool, useTCPInfo bool) []model.CollectorManifest {
	interfaceStatus := model.CollectorDisabled
	if iface != "" {
		interfaceStatus = model.CollectorEnabled
	}
	interruptStatus := model.CollectorDisabled
	if iface != "" {
		interruptStatus = model.CollectorEnabled
	}
	qdiscStatus := model.CollectorDisabled
	if iface != "" {
		qdiscStatus = model.CollectorEnabled
	}
	processStatus := model.CollectorDisabled
	if pid > 0 {
		processStatus = model.CollectorEnabled
	}
	ebpfStatus := model.CollectorDisabled
	if useEBPF {
		ebpfStatus = model.CollectorEnabled
	}
	tcpInfoStatus := model.CollectorDisabled
	if useTCPInfo {
		tcpInfoStatus = model.CollectorEnabled
	}

	return []model.CollectorManifest{
		{
			CollectorName:   "proc_tcp",
			Status:          model.CollectorEnabled,
			VisibilityScope: "host-wide TCP counters; not scoped to an interface, process, socket, or flow",
		},
		{
			CollectorName:   "proc_tcp_sockets",
			Status:          model.CollectorEnabled,
			VisibilityScope: "network-namespace TCP socket queue aggregates from /proc/net/tcp and /proc/net/tcp6",
		},
		{
			CollectorName:   "proc_softirq",
			Status:          model.CollectorEnabled,
			VisibilityScope: "host-wide NET_RX and NET_TX softirq counters preserved per CPU and as totals",
		},
		{
			CollectorName:   "proc_cpu",
			Status:          model.CollectorEnabled,
			VisibilityScope: "host per-CPU scheduler counters from /proc/stat and optional CPU pressure from /proc/pressure/cpu",
		},
		{
			CollectorName:   "proc_pid_schedstat",
			Status:          processStatus,
			VisibilityScope: "selected process scheduler runtime, runqueue wait time and timeslices from /proc/<pid>/schedstat",
		},
		{
			CollectorName:   "interface_stats",
			Status:          interfaceStatus,
			VisibilityScope: "selected network interface",
		},
		{
			CollectorName:   "proc_interrupts",
			Status:          interruptStatus,
			VisibilityScope: "host interrupt counts and affinity for IRQs associated with the selected interface",
		},
		{
			CollectorName:   "numa_topology",
			Status:          interruptStatus,
			VisibilityScope: "NUMA node of the selected interface and CPUs in each host node, read once per capture",
		},
		{
			CollectorName:   "numa_memory",
			Status:          interruptStatus,
			VisibilityScope: "host-wide page allocation counters per NUMA node; not scoped to an interface or process",
		},
		{
			CollectorName:   "tc_qdisc",
			Status:          qdiscStatus,
			VisibilityScope: "qdisc counters for the selected interface from tc -s qdisc",
		},
		{
			CollectorName:   "ebpf_tcp_retransmit",
			Status:          ebpfStatus,
			VisibilityScope: "host-wide TCP retransmission events; not scoped to an interface, process, socket, or flow",
		},
		{
			CollectorName:   "ebpf_tcp_connect",
			Status:          ebpfStatus,
			VisibilityScope: "host-wide completed TCP connect latency histogram; not scoped to interface or process",
		},
		{
			CollectorName:   "ss_tcp_info",
			Status:          tcpInfoStatus,
			VisibilityScope: "network-namespace TCP RTT and congestion details from ss -tin; includes endpoint metadata",
		},
	}
}

func syncEBPFCollectorStatuses(r *model.Recording) {
	for _, feature := range r.EBPFFeatures {
		name := ""
		switch feature.Name {
		case model.EBPFFeatureTCPRetransmitEvents:
			name = "ebpf_tcp_retransmit"
		case model.EBPFFeatureTCPConnectLatency:
			name = "ebpf_tcp_connect"
		}
		if name != "" {
			_ = updateCollectorStatus(r.Collectors, name, feature.Status, feature.Reason)
		}
	}
}

func updateCollectorStatus(collectors []model.CollectorManifest, name string, status model.CollectorStatus, reason string) error {
	for i := range collectors {
		if collectors[i].CollectorName == name {
			collectors[i].Status = status
			collectors[i].FailureReason = reason
			return nil
		}
	}
	return fmt.Errorf("collector %q not found in manifest", name)
}
