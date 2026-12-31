package hub

import (
	"net/http"

	"github.com/zekihan/go-commons/metrics"
)

// Aggregate gauges served on /metrics. Labels stay empty: per-machine values
// would turn machine identities into label cardinality, so only totals are
// exported.
const (
	metricConnectedMachines = "t3mesh_connected_machines"
	metricOpenStreams       = "t3mesh_open_streams"
)

// MetricsRegistry is the hub's Prometheus registry: request counts and
// durations, the aggregate mesh gauges, and Go runtime and process metrics.
func (server *Server) MetricsRegistry() *metrics.Registry {
	return server.metrics
}

func (server *Server) metricsHandler() http.Handler {
	connected := server.metrics.Gauge(metricConnectedMachines, nil)
	streams := server.metrics.Gauge(metricOpenStreams, nil)
	handler := server.metrics.Handler()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var machines, openStreams int64

		server.mu.Lock()
		for _, state := range server.machines {
			if state.newestLive() != nil {
				machines++
			}

			// A retiring session can still have streams open.
			for _, sess := range state.sessions {
				openStreams += sess.streams.Load()
			}
		}

		connected.Set(float64(machines))
		streams.Set(float64(openStreams))
		server.mu.Unlock()

		handler.ServeHTTP(w, r)
	})
}
