package nodes

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/relay/internal/clean"
	"github.com/DIMO-Network/node-services/relay/internal/deliver"
	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

// Manager runs a delivery for every node with a routed vehicle, and none for
// any other. Each has a consumer group, a connection and goroutines of its own.
type Manager struct {
	Nodes  *List
	Routes deliver.Routes
	// Kafka are the options every node's client shares: the brokers.
	Kafka  []kgo.Opt
	Topics []string
	// Worker is a worker for a node, less its Kafka client and connection.
	Worker func(node string) *deliver.Worker
	// Conn is the way to a node.
	Conn    func(Info) *Conn
	Metrics *metrics.Collector
	Log     *slog.Logger
	// Restart is how long a worker whose Kafka failed waits; nil is
	// deliver.Backoff.
	Restart func(attempt int) time.Duration

	mu      sync.Mutex
	running map[string]*delivery
}

type delivery struct {
	host     string
	stop     context.CancelFunc
	stopping bool
	done     chan struct{}
}

// Run reads the node list now and every 30 s, and matches the running
// deliveries to it and to the routes every 5 s, until ctx is done. A node-control
// that does not answer never delays the matching.
func (m *Manager) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			if err := m.Nodes.Refresh(ctx); err != nil && ctx.Err() == nil {
				m.Log.Error("reading the node list", "err", clean.Error(err))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
		}
	}()
	for {
		m.Match(ctx)
		select {
		case <-ctx.Done():
			m.stopAll()
			wg.Wait()
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// Match starts and stops deliveries so that exactly the nodes with a routed
// vehicle have one.
func (m *Manager) Match(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	want := map[string]Info{}
	for _, n := range m.Nodes.All() {
		if _, ok := m.Routes.Earliest(n.ID); ok {
			want[n.ID] = n
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running == nil {
		m.running = map[string]*delivery{}
	}
	for id, d := range m.running {
		if n, ok := want[id]; ok && n.Hostname == d.host && !d.stopping {
			continue
		}
		d.stop()
		d.stopping = true
		select {
		case <-d.done:
			delete(m.running, id)
		default: // still stopping: looked at again on the next pass
		}
	}
	for id, n := range want {
		if m.running[id] != nil {
			continue
		}
		ctx, stop := context.WithCancel(ctx)
		d := &delivery{host: n.Hostname, stop: stop, done: make(chan struct{})}
		m.running[id] = d
		go func() {
			defer close(d.done)
			m.deliver(ctx, n)
		}()
	}
}

// Running is the ids of the nodes with a delivery.
func (m *Manager) Running() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.running))
	for id := range m.running {
		out = append(out, id)
	}
	return out
}

func (m *Manager) stopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.running {
		d.stop()
	}
	for id, d := range m.running {
		<-d.done
		delete(m.running, id)
	}
}

type source struct {
	*deliver.Worker
	*Conn
}

func (m *Manager) deliver(ctx context.Context, n Info) {
	conn := m.Conn(n)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); conn.Run(ctx) }()
	defer wg.Wait()
	defer m.Metrics.Untrack(n.ID)
	restart := m.Restart
	if restart == nil {
		restart = deliver.Backoff
	}
	for attempt := 0; ctx.Err() == nil; attempt++ {
		started := time.Now()
		err := m.work(ctx, n, conn)
		if ctx.Err() != nil {
			return
		}
		m.Log.Error("delivery stopped; starting it again", "node", n.ID, "err", clean.Error(err))
		if time.Since(started) > 10*time.Minute {
			attempt = 0
		}
		select {
		case <-ctx.Done():
		case <-time.After(restart(attempt)):
		}
	}
}

var errNoRoute = errors.New("no vehicle is routed to the node just now")

func (m *Manager) work(ctx context.Context, n Info, conn *Conn) error {
	since, ok := m.Routes.Earliest(n.ID)
	if !ok {
		// A new group would begin at a time that is only a guess, past what waits.
		return errNoRoute
	}
	w := m.Worker(n.ID)
	w.Din = conn.Din
	client, err := kgo.NewClient(append(append([]kgo.Opt{}, m.Kafka...), w.KafkaOpts(since, m.Topics...)...)...)
	if err != nil {
		return err
	}
	defer client.Close()
	w.Kafka = client
	m.Metrics.Track(n.ID, source{w, conn})
	return w.Run(ctx)
}
