package ebpfcollector

import (
	"errors"
	"fmt"

	"github.com/eraycep/netdiag/internal/model"
)

type retransmitSource interface {
	Sample(int) (model.EBPFStats, error)
	Close() error
}

type connectSource interface {
	Sample() (model.EBPFConnectStats, error)
	Close() error
}

// Collector owns independent retransmission and connect-latency collectors.
type Collector struct {
	retransmit retransmitSource
	connect    connectSource
	features   []model.EBPFFeatureStatus
}

func New() (*Collector, error) {
	return newCollector(
		func() (retransmitSource, error) { return newRetransmitCollector() },
		func() (connectSource, error) { return NewConnectCollector() },
	)
}

func newCollector(openRetransmit func() (retransmitSource, error), openConnect func() (connectSource, error)) (*Collector, error) {
	c := &Collector{features: EnabledFeatures()}
	retransmit, retransmitErr := openRetransmit()
	if retransmitErr != nil {
		c.setRetransmitStatus(retransmitErr)
	} else {
		c.retransmit = retransmit
	}
	connect, connectErr := openConnect()
	if connectErr != nil {
		c.setFeatureStatus(model.EBPFFeatureTCPConnectLatency, connectErr)
	} else {
		c.connect = connect
	}
	if retransmitErr != nil && connectErr != nil {
		return nil, fmt.Errorf("initialize eBPF collectors: %w", errors.Join(retransmitErr, connectErr))
	}
	return c, nil
}

func (c *Collector) Sample(maxFlows int) (model.EBPFStats, error) {
	if c == nil {
		return model.EBPFStats{}, errors.New("eBPF collector is not initialized")
	}
	if maxFlows < 0 {
		return model.EBPFStats{}, errors.New("max flows must be non-negative")
	}
	var stats model.EBPFStats
	if c.retransmit != nil {
		var err error
		stats, err = c.retransmit.Sample(maxFlows)
		c.setRetransmitStatus(err)
		if err != nil {
			stats = model.EBPFStats{FeatureErrors: []model.EBPFFeatureError{{Name: model.EBPFFeatureTCPRetransmitEvents, Error: err.Error()}}}
		} else {
			for _, failure := range stats.FeatureErrors {
				c.setFeatureStatus(failure.Name, errors.New(failure.Error))
			}
		}
	}
	if c.connect != nil {
		connect, err := c.connect.Sample()
		c.setFeatureStatus(model.EBPFFeatureTCPConnectLatency, err)
		if err != nil {
			stats.FeatureErrors = append(stats.FeatureErrors, model.EBPFFeatureError{Name: model.EBPFFeatureTCPConnectLatency, Error: err.Error()})
		} else {
			stats.TCPConnect = &connect
		}
	}
	// Sample failures are feature-local; keep polling the other collector.
	return stats, nil
}

func (c *Collector) Features() []model.EBPFFeatureStatus {
	if c == nil || c.features == nil {
		return UnavailableFeatures("collector was not initialized")
	}
	return append([]model.EBPFFeatureStatus(nil), c.features...)
}

func (c *Collector) setRetransmitStatus(err error) {
	for _, name := range []string{model.EBPFFeatureTCPRetransmitEvents, model.EBPFFeatureTCPRetransmitIPv4Flows, model.EBPFFeatureTCPRetransmitIPv6Flows} {
		c.setFeatureStatus(name, err)
	}
}

func (c *Collector) setFeatureStatus(name string, err error) {
	for i := range c.features {
		if c.features[i].Name != name {
			continue
		}
		c.features[i].Status = model.CollectorEnabled
		c.features[i].Reason = ""
		if err != nil {
			c.features[i].Status = model.CollectorUnavailable
			c.features[i].Reason = err.Error()
		}
	}
}

func (c *Collector) Close() error {
	if c == nil {
		return nil
	}
	var errs []error
	if c.retransmit != nil {
		errs = append(errs, c.retransmit.Close())
		c.retransmit = nil
	}
	if c.connect != nil {
		errs = append(errs, c.connect.Close())
		c.connect = nil
	}
	return errors.Join(errs...)
}
