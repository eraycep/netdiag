package ebpfcollector

import (
	"errors"
	"testing"

	"github.com/eraycep/netdiag/internal/model"
)

type fakeRetransmitSource struct {
	stats  model.EBPFStats
	err    error
	closes int
}

func (f *fakeRetransmitSource) Sample(int) (model.EBPFStats, error) { return f.stats, f.err }
func (f *fakeRetransmitSource) Close() error                        { f.closes++; return f.err }

type fakeConnectSource struct {
	err    error
	closes int
}

func (f *fakeConnectSource) Sample() (model.EBPFConnectStats, error) {
	return model.EBPFConnectStats{LatencyBuckets: make([]uint64, 7)}, f.err
}
func (f *fakeConnectSource) Close() error { f.closes++; return f.err }

func TestCombinedCollectorPartialInitialization(t *testing.T) {
	failure := errors.New("probe unavailable")
	for _, side := range []string{"neither", "retransmit", "connect", "both"} {
		t.Run(side, func(t *testing.T) {
			r := &fakeRetransmitSource{stats: model.EBPFStats{TCPRetransmitEvents: 17}}
			connect := &fakeConnectSource{}
			c, err := newCollector(func() (retransmitSource, error) {
				if side == "retransmit" || side == "both" {
					return nil, failure
				}
				return r, nil
			}, func() (connectSource, error) {
				if side == "connect" || side == "both" {
					return nil, failure
				}
				return connect, nil
			})
			if side == "both" {
				if !errors.Is(err, failure) || c != nil {
					t.Fatalf("got %v, %v", c, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			stats, err := c.Sample(10)
			if err != nil {
				t.Fatal(err)
			}
			if (stats.TCPConnect != nil) != (side != "connect") {
				t.Fatalf("connect availability: %+v", stats)
			}
			if side != "retransmit" && stats.TCPRetransmitEvents != 17 {
				t.Fatal("lost retransmit data")
			}
			for _, f := range c.Features() {
				unavailable := side == "retransmit" && f.Name != model.EBPFFeatureTCPConnectLatency || side == "connect" && f.Name == model.EBPFFeatureTCPConnectLatency
				if (f.Status == model.CollectorUnavailable) != unavailable {
					t.Fatalf("wrong status: %+v", f)
				}
			}
		})
	}
}

func TestCombinedCollectorSamplingFailureAndRecovery(t *testing.T) {
	r := &fakeRetransmitSource{stats: model.EBPFStats{TCPRetransmitEvents: 17}}
	connect := &fakeConnectSource{}
	c, _ := newCollector(func() (retransmitSource, error) { return r, nil }, func() (connectSource, error) { return connect, nil })
	defer c.Close()
	for _, side := range []string{"connect", "retransmit", "both", "neither"} {
		r.err, connect.err = nil, nil
		if side == "connect" || side == "both" {
			connect.err = errors.New("connect read failed")
		}
		if side == "retransmit" || side == "both" {
			r.err = errors.New("retransmit read failed")
		}
		stats, err := c.Sample(10)
		if err != nil {
			t.Fatal(err)
		}
		if (stats.TCPConnect != nil) != (connect.err == nil) {
			t.Fatalf("wrong connect presence for %s", side)
		}
		if r.err == nil && stats.TCPRetransmitEvents != 17 {
			t.Fatal("lost retransmit data")
		}
		wantErrors := 0
		if r.err != nil {
			wantErrors++
		}
		if connect.err != nil {
			wantErrors++
		}
		if len(stats.FeatureErrors) != wantErrors {
			t.Fatalf("%s: %+v", side, stats.FeatureErrors)
		}
		for _, f := range c.Features() {
			failed := r.err != nil
			if f.Name == model.EBPFFeatureTCPConnectLatency {
				failed = connect.err != nil
			}
			if (f.Status == model.CollectorUnavailable) != failed {
				t.Fatalf("%s: %+v", side, f)
			}
		}
	}
}

func TestCombinedCollectorCloseAttemptsBothResources(t *testing.T) {
	r := &fakeRetransmitSource{err: errors.New("retransmit close failed")}
	connect := &fakeConnectSource{err: errors.New("connect close failed")}
	c := &Collector{retransmit: r, connect: connect}
	err := c.Close()
	if !errors.Is(err, r.err) || !errors.Is(err, connect.err) {
		t.Fatalf("lost close errors: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if r.closes != 1 || connect.closes != 1 {
		t.Fatal("resources closed more than once")
	}
}
