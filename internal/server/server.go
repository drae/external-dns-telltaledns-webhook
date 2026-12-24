// Package server exposes the provider to ExternalDNS, and health and metrics to Kubernetes.
package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	log "github.com/sirupsen/logrus"
	"sigs.k8s.io/external-dns/provider"
	"sigs.k8s.io/external-dns/provider/webhook/api"
)

const (
	maxBodyBytes    = 32 << 20
	readyCacheTime  = 15 * time.Second
	shutdownTimeout = 20 * time.Second
)

// Webhook returns the handler ExternalDNS talks to.
func Webhook(p provider.Provider) http.Handler {
	hook := api.WebhookServer{Provider: p, MaxBodySize: maxBodyBytes}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", hook.NegotiateHandler)
	mux.HandleFunc(api.UrlRecords, hook.RecordsHandler)
	mux.HandleFunc(api.UrlAdjustEndpoints, hook.AdjustEndpointsHandler)
	return mux
}

// Ops returns the handler for health checks and metrics. check tells whether
// TelltaleDNS answers and accepts the token.
func Ops(registry *prometheus.Registry, check func(context.Context) error) http.Handler {
	mux := http.NewServeMux()
	// Liveness doesn't depend on TelltaleDNS: a restart wouldn't bring it back.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	ready := &readiness{check: check}
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := ready.get(r.Context()); err != nil {
			http.Error(w, "TelltaleDNS isn't usable, see the log", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	return mux
}

type readiness struct {
	check func(context.Context) error

	mu      sync.Mutex
	checked time.Time
	err     error
}

func (r *readiness) get(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.checked.IsZero() && time.Since(r.checked) < readyCacheTime {
		return r.err
	}
	// A probe that gives up early shouldn't be remembered as a failure.
	r.err = r.check(context.WithoutCancel(ctx))
	r.checked = time.Now()
	if r.err != nil {
		log.Warnf("Not ready: %v", r.err)
	}
	return r.err
}

// Run serves every handler on its address until ctx ends or one of them fails.
func Run(ctx context.Context, handlers map[string]http.Handler) error {
	var servers []*http.Server
	failed := make(chan error, len(handlers))
	for addr, handler := range handlers {
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
		if err != nil {
			for _, s := range servers {
				_ = s.Close()
			}
			return err
		}
		s := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}
		servers = append(servers, s)
		log.Infof("Listening on %s", listener.Addr())
		go func() { failed <- s.Serve(listener) }()
	}

	var err error
	select {
	case <-ctx.Done():
		log.Info("Shutting down")
	case err = <-failed:
	}
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	for _, s := range servers {
		err = errors.Join(err, s.Shutdown(stop))
	}
	return err
}
