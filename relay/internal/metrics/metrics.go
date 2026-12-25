// Package metrics holds the relay's metrics. Labels name a node, never a
// vehicle or a person.
package metrics

import (
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Results of Events.
const (
	Sent      = "sent"
	NoGrant   = "no_grant"
	Malformed = "malformed"
	BadTime   = "bad_time"
	Duplicate = "duplicate"
	TooEarly  = "before_connection"
	Unchecked = "unchecked"
)

// Why a node doesn't take a vehicle's events, in din's words. A node can say
// anything, so whatever else it says is WhyOther.
const (
	WhyUnavailable = "unavailable"
	WhyOther       = "other"
)

var whys = []string{WhyUnavailable, "time-ahead", "malformed", "source", "signature", WhyOther}

// Why is the label for what a node said.
func Why(code string) string {
	if slices.Contains(whys, code) {
		return code
	}
	return WhyOther
}

var (
	// Events counts events by how they ended.
	Events = promauto.NewCounterVec(prometheus.CounterOpts{Name: "node_relay_events_total",
		Help: "Events by outcome: sent, no_grant (the vehicle has no grant for the relay), malformed (the relay can't use the event), bad_time (its time is one no node takes), duplicate, before_connection (recorded before the vehicle was connected), unchecked (the node would not take the vehicle's events for 72 hours, or while more waited than one vehicle's share)."}, []string{"node", "result"})
	// Lost counts records Kafka deleted before the relay read them.
	Lost = promauto.NewCounterVec(prometheus.CounterOpts{Name: "node_relay_lost_records_total",
		Help: "Records that left the topic before this node's group read them."}, []string{"node"})
	// PostSeconds times one request to a node's din.
	PostSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{Name: "node_relay_post_seconds",
		Help: "One request to a node's din.", Buckets: []float64{.05, .1, .25, .5, 1, 2.5, 5, 10, 30}}, []string{"node"})
	// LastRecord is when a worker last got a record from Kafka.
	LastRecord = promauto.NewGauge(prometheus.GaugeOpts{Name: "node_relay_last_record_timestamp_seconds",
		Help: "When Kafka last gave this pod a record, for any node; when its first delivery began if it never did."})
	// Links counts connections by state.
	Links = promauto.NewGaugeVec(prometheus.GaugeOpts{Name: "node_relay_links",
		Help: "Connected vehicles by state. The node of a node-unlisted one is not on node-control's list: nothing is sent, and after a day it is stopped. The same goes for a no-grant one, which the org host finds no grant for."}, []string{"state"})
	// Linked counts what the limit of one node counts.
	Linked = promauto.NewGaugeVec(prometheus.GaugeOpts{Name: "node_relay_linked_vehicles",
		Help: "Vehicles connected to a node, whether they send or not. MAX_VEHICLES_PER_NODE is the most that it may have."}, []string{"node"})
	// Unlisted names the nodes of the node-unlisted links, for an alert each.
	Unlisted = promauto.NewGaugeVec(prometheus.GaugeOpts{Name: "node_relay_unlisted_vehicles",
		Help: "Vehicles connected to a node that is not on node-control's list. A node that is on it has no series."}, []string{"node"})
)

var started sync.Once

// Started says that a delivery began, from when on Kafka has to give records.
func Started() { started.Do(LastRecord.SetToCurrentTime) }

// Source is one node's delivery, read at every scrape.
type Source interface {
	// OldestUnsent is when the oldest record was produced that the node could have
	// taken by now; zero when there is none.
	OldestUnsent() time.Time
	// Waiting is how many vehicles' events the node doesn't take though it takes
	// others', by Why, and how many events wait in memory in all.
	Waiting() (vehicles map[string]int, events int)
	// LagRecords is how many records the group has not finished.
	LagRecords() int64
	// CertificateNotAfter is zero before the first certificate.
	CertificateNotAfter() time.Time
	// RefusesRelay is whether the node's last answer refused the relay itself.
	RefusesRelay() bool
}

// Ages says how old each of the relay's checks is; ok is false before the first.
type Ages interface {
	CheckAges() (owner, address, grant time.Duration, ok bool)
	NodeListAge() (time.Duration, bool)
}

// Collector reports the metrics that are a function of now.
type Collector struct {
	Now  func() time.Time
	Ages Ages

	mu    sync.Mutex
	nodes map[string]Source
}

var (
	oldestDesc   = prometheus.NewDesc("node_relay_oldest_unsent_seconds", "Age of the oldest record this pod holds for the node; 0 when there is none. What waits for its vehicle only, while the node takes others', does not count.", []string{"node"}, nil)
	vehiclesDesc = prometheus.NewDesc("node_relay_waiting_vehicles", "Vehicles whose events the node refuses for now though it takes others', by what it says.", []string{"node", "why"}, nil)
	eventsDesc   = prometheus.NewDesc("node_relay_waiting_events", "Events this pod holds that the node refused for now, and those behind them.", []string{"node"}, nil)
	lagDesc      = prometheus.NewDesc("node_relay_lag_records", "Records the node's group has not finished, over this pod's partitions, as of its last fetch.", []string{"node"}, nil)
	certDesc     = prometheus.NewDesc("node_relay_certificate_not_after_seconds", "When the relay's certificate for the node expires, as a Unix time.", []string{"node"}, nil)
	refusesDesc  = prometheus.NewDesc("node_relay_node_refuses_relay", "1 when the node refuses the relay itself: not on its list, or a bad DID or key.", []string{"node"}, nil)
	checkDesc    = prometheus.NewDesc("node_relay_check_age_seconds", "Time since the last complete check of the owners, the addresses or the grants.", []string{"check"}, nil)
	listDesc     = prometheus.NewDesc("node_relay_node_list_age_seconds", "Time since node-control last answered with the node list.", nil, nil)
)

// Track reports s under node until Untrack.
func (c *Collector) Track(node string, s Source) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nodes == nil {
		c.nodes = map[string]Source{}
	}
	c.nodes[node] = s
}

// Untrack stops reporting node.
func (c *Collector) Untrack(node string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.nodes, node)
	PostSeconds.DeleteLabelValues(node)
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{oldestDesc, vehiclesDesc, eventsDesc, lagDesc, certDesc, refusesDesc, checkDesc, listDesc} {
		ch <- d
	}
}

// Collect implements prometheus.Collector.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for node, s := range c.nodes {
		oldest := 0.0
		if t := s.OldestUnsent(); !t.IsZero() {
			oldest = max(0, c.now().Sub(t).Seconds())
		}
		gauge(oldestDesc, oldest, node)
		vehicles, events := s.Waiting()
		for _, why := range whys {
			gauge(vehiclesDesc, float64(vehicles[why]), node, why)
		}
		gauge(eventsDesc, float64(events), node)
		gauge(lagDesc, float64(s.LagRecords()), node)
		if t := s.CertificateNotAfter(); !t.IsZero() {
			gauge(certDesc, float64(t.Unix()), node)
		}
		refuses := 0.0
		if s.RefusesRelay() {
			refuses = 1
		}
		gauge(refusesDesc, refuses, node)
	}
	if c.Ages == nil {
		return
	}
	if owner, address, grant, ok := c.Ages.CheckAges(); ok {
		gauge(checkDesc, owner.Seconds(), "owner")
		gauge(checkDesc, address.Seconds(), "address")
		gauge(checkDesc, grant.Seconds(), "grant")
	}
	if age, ok := c.Ages.NodeListAge(); ok {
		gauge(listDesc, age.Seconds())
	}
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}
