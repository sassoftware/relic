package zhttp

import (
	"context"
	"log/slog"
	"net/http"
	"sync"

	"github.com/rs/zerolog"
	"github.com/sassoftware/relic/v8/internal/checkmanager"
)

type CheckManager struct {
	// Handler to call when all health checks are successful.
	// If nil, the default writes a plaintext "OK" response.
	HealthyHandler http.HandlerFunc
	// Logger to send check status to. If nil, uses slog.Default().
	Logger *slog.Logger

	checks []*checkmanager.Check
	mu     sync.RWMutex
}

type Check = checkmanager.CheckConfig

// Add a callback to invoke periodically in the background
func (m *CheckManager) Add(check Check) {
	c := checkmanager.NewCheck(context.Background(), check, m.Logger)
	m.mu.Lock()
	m.checks = append(m.checks, c)
	m.mu.Unlock()
}

// Status returns "unhealthy" if a check is failing, "stuck" if a check is not
// responding, or the empty string if all checks are healthy.
func (m *CheckManager) Status() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, check := range m.checks {
		if state := check.State(); state != "" {
			return state
		}
	}
	return ""
}

// Handler returns a 503 Service Unavailable error if any check is failing or if
// the server is paused or shutting down, otherwise it returns 200 OK.
func (m *CheckManager) Handler(rw http.ResponseWriter, req *http.Request) {
	if status := m.Status(); status != "" {
		AppendAccessLog(req, func(e *zerolog.Event) { e.Str("server_status", status) })
		http.Error(rw, "server status is "+status, http.StatusServiceUnavailable)
		return
	}
	DontLog(req)
	f := m.HealthyHandler
	if f == nil {
		f = defaultHealthy
	}
	f(rw, req)
}

// Alive writes a plain 200 OK response, for use as a liveness check
func Alive(rw http.ResponseWriter, req *http.Request) {
	DontLog(req)
	defaultHealthy(rw, req)
}

func defaultHealthy(rw http.ResponseWriter, req *http.Request) {
	_, _ = rw.Write([]byte("OK\n"))
}
