// Package telltale is a small client for the local records part of the
// TelltaleDNS management API.
package telltale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// SourceFile marks a name defined in TelltaleDNS's config files. The API
	// refuses to change it.
	SourceFile = "file"

	// reasonHeader ends up in the TelltaleDNS audit log. Agent tokens must send it.
	reasonHeader = "X-Telltale-Reason"

	maxResponseBytes = 32 << 20
	maxErrorBytes    = 64 << 10
)

// Record is one DNS record of a local name.
type Record struct {
	Type  string  `json:"type"`
	Value string  `json:"value"`
	TTL   *uint32 `json:"ttl,omitempty"`
}

// Name is a name TelltaleDNS answers itself.
type Name struct {
	Name    string   `json:"name"`
	Records []Record `json:"records"`
	Source  string   `json:"source"`
}

// ReadOnly reports whether the name can't be changed through the API.
func (n Name) ReadOnly() bool { return n.Source == SourceFile }

// APIError is an error answer from TelltaleDNS.
type APIError struct {
	Status     int
	Code       string `json:"code"`
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	Hint       string `json:"hint"`
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "telltaledns answered %d", e.Status)
	if e.Code != "" {
		fmt.Fprintf(&b, " (%s)", e.Code)
	}
	if e.Detail != "" {
		b.WriteString(": " + e.Detail)
	}
	if e.Hint != "" {
		b.WriteString(" (hint: " + e.Hint + ")")
	}
	return b.String()
}

// StatusOf returns the HTTP status of an APIError, or 0 for any other error.
func StatusOf(err error) int {
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		return apiErr.Status
	}
	return 0
}

// IsBusy reports whether TelltaleDNS asked to try again later.
func IsBusy(err error) bool {
	status := StatusOf(err)
	return status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

// Observer is told about every finished request. code is 0 when there was no answer.
type Observer func(method string, code int, elapsed time.Duration)

// Client talks to one TelltaleDNS node.
type Client struct {
	base    *url.URL
	token   func() (string, error)
	http    *http.Client
	dryRun  bool
	reason  string
	observe Observer
}

// Options configures a Client.
type Options struct {
	// URL is the root of the TelltaleDNS web UI and API, such as http://192.0.2.1:8053.
	URL string
	// Token returns the API token. It's called for each request, so a token can be rotated.
	Token func() (string, error)
	// HTTPClient is used for every request. It should have a timeout.
	HTTPClient *http.Client
	// DryRun asks TelltaleDNS to validate changes without applying them.
	DryRun bool
	// Reason explains the changes in the TelltaleDNS audit log.
	Reason string
	// Observer may be nil.
	Observer Observer
}

// New returns a client.
func New(opts Options) (*Client, error) {
	base, err := url.Parse(strings.TrimRight(opts.URL, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid TelltaleDNS URL: %w", err)
	}
	if (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("invalid TelltaleDNS URL %q: expected http://host:port or https://host:port", opts.URL)
	}
	if opts.Token == nil || opts.HTTPClient == nil || opts.Reason == "" {
		return nil, errors.New("a token, an HTTP client and a reason are required")
	}
	observe := opts.Observer
	if observe == nil {
		observe = func(string, int, time.Duration) {}
	}
	return &Client{base: base, token: opts.Token, http: opts.HTTPClient, dryRun: opts.DryRun, reason: opts.Reason, observe: observe}, nil
}

// List returns every local name and the configuration version they belong to.
func (c *Client) List(ctx context.Context) ([]Name, string, error) {
	var out struct {
		Items []Name `json:"items"`
	}
	version, err := c.do(ctx, http.MethodGet, "", "", nil, &out)
	return out.Items, version, err
}

// Put replaces all records of a name. It fails with status 412 when the
// configuration is no longer at version. It returns the new version.
func (c *Client) Put(ctx context.Context, name string, records []Record, version string) (string, error) {
	body, err := json.Marshal(map[string]any{"records": records})
	if err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodPut, name, version, body, nil)
}

// Delete removes a name, with the same version check as Put.
func (c *Client) Delete(ctx context.Context, name, version string) (string, error) {
	return c.do(ctx, http.MethodDelete, name, version, nil, nil)
}

func (c *Client) do(ctx context.Context, method, name, version string, body []byte, out any) (string, error) {
	target := c.base.JoinPath("api", "v1", "records")
	if name != "" {
		target = target.JoinPath(url.PathEscape(name))
	}
	write := method != http.MethodGet
	if write && c.dryRun {
		target.RawQuery = "dryRun=true"
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	token, err := c.token()
	if err != nil {
		return "", fmt.Errorf("reading the API token: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if write {
		req.Header.Set(reasonHeader, c.reason)
		if version != "" {
			req.Header.Set("If-Match", version)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	start := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		c.observe(method, 0, time.Since(start))
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	c.observe(method, resp.StatusCode, time.Since(start))

	if resp.StatusCode != http.StatusOK {
		return "", decodeError(resp)
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
			return "", fmt.Errorf("decoding the TelltaleDNS answer: %w", err)
		}
	}
	// Leave the connection reusable.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBytes))
	return resp.Header.Get("ETag"), nil
}

func decodeError(resp *http.Response) error {
	apiErr := &APIError{}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
	// Something in front of TelltaleDNS may answer with a page instead of JSON.
	if json.Unmarshal(body, apiErr) != nil {
		apiErr = &APIError{Detail: http.StatusText(resp.StatusCode)}
	}
	apiErr.Status = resp.StatusCode
	if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds > 0 {
		apiErr.RetryAfter = time.Duration(seconds) * time.Second
	}
	return apiErr
}
