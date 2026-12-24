package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/external-dns/provider"
)

func status(h http.Handler, path string) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w.Code
}

func TestOps(t *testing.T) {
	calls := 0
	h := Ops(prometheus.NewRegistry(), func(context.Context) error { calls++; return errors.New("down") })
	if got := status(h, "/healthz"); got != 200 {
		t.Errorf("/healthz: %d", got)
	}
	for range 3 {
		if got := status(h, "/readyz"); got != 503 {
			t.Errorf("/readyz: %d", got)
		}
	}
	if calls != 1 {
		t.Errorf("TelltaleDNS was asked %d times", calls)
	}
	if got := status(h, "/metrics"); got != 200 {
		t.Errorf("/metrics: %d", got)
	}
}

type nothing struct{ provider.Provider }

func TestWebhookRejectsUnknownPaths(t *testing.T) {
	if got := status(Webhook(nothing{}), "/other"); got != 404 {
		t.Errorf("got %d", got)
	}
}
