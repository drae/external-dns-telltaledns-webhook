package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"sigs.k8s.io/external-dns/endpoint"
)

// Who the webhook works for.
const (
	modeExternalDNS = "external-dns"
	modeDNSWeaver   = "dnsweaver"
)

type config struct {
	mode        string
	targets     []string
	url         string
	token       func() (string, error)
	httpClient  *http.Client
	dryRun      bool
	filter      *endpoint.DomainFilter
	webhookAddr string
	opsAddr     string
	logLevel    log.Level
	logJSON     bool
}

// loadConfig reads the settings from environment variables. It reports every
// problem at once.
func loadConfig(getenv func(string) string) (*config, error) {
	env := &reader{getenv: getenv}
	cfg := &config{
		mode:        env.str("MODE", modeExternalDNS),
		targets:     env.list("DNSWEAVER_TARGETS"),
		url:         env.str("TELLTALE_URL", ""),
		dryRun:      env.boolean("DRY_RUN", false),
		webhookAddr: env.str("WEBHOOK_ADDR", "127.0.0.1:8888"),
		opsAddr:     env.str("METRICS_ADDR", ":8080"),
	}
	if cfg.url == "" {
		env.fail("TELLTALE_URL", errors.New("required, for example http://192.0.2.1:8053"))
	}

	switch cfg.mode {
	case modeExternalDNS:
	case modeDNSWeaver:
		if len(cfg.targets) == 0 {
			env.fail("DNSWEAVER_TARGETS", errors.New("required, the addresses DNSWeaver may point names at"))
		}
	default:
		env.fail("MODE", fmt.Errorf("%q is neither %s nor %s", cfg.mode, modeExternalDNS, modeDNSWeaver))
	}

	token, tokenFile := env.str("TELLTALE_TOKEN", ""), env.str("TELLTALE_TOKEN_FILE", "")
	switch {
	case (token == "") == (tokenFile == ""):
		env.fail("TELLTALE_TOKEN", errors.New("set either TELLTALE_TOKEN or TELLTALE_TOKEN_FILE"))
	case token != "":
		cfg.token = func() (string, error) { return token, nil }
	default:
		cfg.token = func() (string, error) { return readToken(tokenFile) }
		if _, err := cfg.token(); err != nil {
			env.fail("TELLTALE_TOKEN_FILE", err)
		}
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: env.boolean("TELLTALE_TLS_SKIP_VERIFY", false), //nolint:gosec // Off unless asked for.
	}
	if caFile := env.str("TELLTALE_CA_FILE", ""); caFile != "" {
		pool, err := readCA(caFile)
		if err != nil {
			env.fail("TELLTALE_CA_FILE", err)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	cfg.httpClient = &http.Client{
		Transport: transport,
		Timeout:   env.duration("TELLTALE_TIMEOUT", 10*time.Second),
		// Following a redirect could send the token somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	include, exclude := env.list("DOMAIN_FILTER"), env.list("EXCLUDE_DOMAIN_FILTER")
	regex, regexExclude := env.regex("REGEX_DOMAIN_FILTER"), env.regex("REGEX_DOMAIN_EXCLUSION")
	switch {
	case regex == nil && regexExclude == nil:
		cfg.filter = endpoint.NewDomainFilterWithExclusions(include, exclude)
	case len(include)+len(exclude) > 0:
		env.fail("REGEX_DOMAIN_FILTER", errors.New("can't be combined with DOMAIN_FILTER or EXCLUDE_DOMAIN_FILTER"))
	default:
		if regex == nil {
			regex = regexp.MustCompile("")
		}
		cfg.filter = endpoint.NewRegexDomainFilter(regex, regexExclude)
	}

	level, err := log.ParseLevel(env.str("LOG_LEVEL", "info"))
	if err != nil {
		env.fail("LOG_LEVEL", err)
	}
	cfg.logLevel = level
	switch format := env.str("LOG_FORMAT", "text"); format {
	case "text", "json":
		cfg.logJSON = format == "json"
	default:
		env.fail("LOG_FORMAT", fmt.Errorf("%q is neither text nor json", format))
	}
	return cfg, errors.Join(env.errs...)
}

func readToken(file string) (string, error) {
	data, err := os.ReadFile(file) //nolint:gosec // The operator chooses the file.
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("%s is empty", file)
	}
	return token, nil
}

func readCA(file string) (*x509.CertPool, error) {
	data, err := os.ReadFile(file) //nolint:gosec // The operator chooses the file.
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s has no PEM certificate", file)
	}
	return pool, nil
}

type reader struct {
	getenv func(string) string
	errs   []error
}

func (r *reader) fail(name string, err error) {
	r.errs = append(r.errs, fmt.Errorf("%s: %w", name, err))
}

func (r *reader) str(name, fallback string) string {
	if value := strings.TrimSpace(r.getenv(name)); value != "" {
		return value
	}
	return fallback
}

func (r *reader) boolean(name string, fallback bool) bool {
	value, err := strconv.ParseBool(r.str(name, strconv.FormatBool(fallback)))
	if err != nil {
		r.fail(name, err)
	}
	return value
}

func (r *reader) duration(name string, fallback time.Duration) time.Duration {
	value, err := time.ParseDuration(r.str(name, fallback.String()))
	if err == nil && value <= 0 {
		err = errors.New("must be more than zero")
	}
	if err != nil {
		r.fail(name, err)
	}
	return value
}

func (r *reader) list(name string) []string {
	var out []string
	for item := range strings.SplitSeq(r.getenv(name), ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func (r *reader) regex(name string) *regexp.Regexp {
	value := r.str(name, "")
	if value == "" {
		return nil
	}
	re, err := regexp.Compile(value)
	if err != nil {
		r.fail(name, err)
	}
	return re
}
