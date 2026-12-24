// Command webhook lets ExternalDNS or DNSWeaver manage TelltaleDNS records.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	log "github.com/sirupsen/logrus"

	"github.com/drae/external-dns-telltaledns-webhook/internal/dnsweaver"
	"github.com/drae/external-dns-telltaledns-webhook/internal/provider"
	"github.com/drae/external-dns-telltaledns-webhook/internal/server"
	"github.com/drae/external-dns-telltaledns-webhook/internal/telltale"
)

// version is set when a release is built.
var version = "dev"

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] == "--version" {
			fmt.Println(version)
			return
		}
		fmt.Fprintln(os.Stderr, "This program is configured with environment variables. The only flag is --version.")
		os.Exit(2)
	}
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	log.SetLevel(cfg.logLevel)
	if cfg.logJSON {
		log.SetFormatter(&log.JSONFormatter{})
	}
	log.Infof("external-dns-telltaledns-webhook %s for %s, managing %s", version, cfg.mode, cfg.url)
	if cfg.dryRun {
		log.Warn("Dry run: TelltaleDNS checks the changes but doesn't apply them")
	}

	registry := prometheus.NewRegistry()
	client, err := telltale.New(telltale.Options{
		URL:        cfg.url,
		Token:      cfg.token,
		HTTPClient: cfg.httpClient,
		DryRun:     cfg.dryRun,
		Reason:     cfg.mode + " sync",
		Observer:   metrics(registry),
	})
	if err != nil {
		return err
	}

	records := provider.New(client, cfg.filter)
	webhook := server.Webhook(records)
	if cfg.mode == modeDNSWeaver {
		webhook = dnsweaver.New(records, cfg.targets)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return server.Run(ctx, map[string]http.Handler{
		cfg.webhookAddr: webhook,
		cfg.opsAddr: server.Ops(registry, func(ctx context.Context) error {
			_, _, err := client.List(ctx)
			if telltale.StatusOf(err) == http.StatusTooManyRequests {
				return nil // It answers, and only knows whose limit was reached by accepting the token.
			}
			return err
		}),
	})
}

func metrics(registry *prometheus.Registry) telltale.Observer {
	info := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "telltaledns_webhook_build_info",
		Help: "Always 1, labelled with the running version.",
	}, []string{"version"})
	info.WithLabelValues(version).Set(1)
	requests := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "telltaledns_webhook_api_request_duration_seconds",
		Help:    "Requests to the TelltaleDNS API. Code 0 means there was no answer.",
		Buckets: prometheus.DefBuckets,
	}, []string{"method", "code"})
	registry.MustRegister(info, requests, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return func(method string, code int, elapsed time.Duration) {
		requests.WithLabelValues(method, strconv.Itoa(code)).Observe(elapsed.Seconds())
	}
}
