package telltale

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// newClient returns a client for a fake TelltaleDNS that answers with handler.
func newClient(t *testing.T, dryRun bool, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client, err := New(Options{
		Reason: "test",
		URL:    srv.URL + "/",
		Token:  func() (string, error) { return "secret", nil },
		DryRun: dryRun,
		HTTPClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestList(t *testing.T) {
	client := newClient(t, true, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/records" || r.URL.RawQuery != "" {
			t.Errorf("got %s %s", r.Method, r.URL)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer secret" {
			t.Errorf("Authorization is %q", got)
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, `{"items":[{"name":"a.example.com","source":"file","records":[{"type":"A","value":"192.0.2.1","ttl":60}]}]}`)
	})
	names, version, err := client.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if version != `"v1"` || len(names) != 1 || !names[0].ReadOnly() || *names[0].Records[0].TTL != 60 {
		t.Errorf("got %+v at version %s", names, version)
	}
}

func TestPut(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		client := newClient(t, dryRun, func(w http.ResponseWriter, r *http.Request) {
			wantQuery := ""
			if dryRun {
				wantQuery = "dryRun=true"
			}
			if r.Method != http.MethodPut || r.URL.Path != "/api/v1/records/*.example.com" || r.URL.RawQuery != wantQuery {
				t.Errorf("dry run %t: got %s %s", dryRun, r.Method, r.URL)
			}
			if got := r.Header.Get("If-Match"); got != `"v1"` {
				t.Errorf("If-Match is %q", got)
			}
			if r.Header.Get(reasonHeader) == "" {
				t.Error("no reason was sent")
			}
			var body struct{ Records []map[string]any }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if _, hasTTL := body.Records[0]["ttl"]; hasTTL {
				t.Error("an unset TTL was sent")
			}
			w.Header().Set("ETag", `"v2"`)
			_, _ = io.WriteString(w, `{}`)
		})
		version, err := client.Put(context.Background(), "*.example.com", []Record{{Type: "A", Value: "192.0.2.1"}}, `"v1"`)
		if err != nil || version != `"v2"` {
			t.Errorf("dry run %t: got version %s, error %v", dryRun, version, err)
		}
	}
}

func TestErrors(t *testing.T) {
	tests := map[string]struct {
		header     string
		value      string
		status     int
		body       string
		wantError  string
		retryAfter time.Duration
	}{
		"problem document": {
			status: 412, body: `{"code":"version_mismatch","detail":"changed meanwhile","hint":"read it again"}`,
			wantError: "telltaledns answered 412 (version_mismatch): changed meanwhile (hint: read it again)",
		},
		"busy": {
			header: "Retry-After", value: "7", status: 429, body: `{}`,
			wantError: "telltaledns answered 429", retryAfter: 7 * time.Second,
		},
		"a page from a proxy": {
			status: 502, body: "<html>", wantError: "telltaledns answered 502: Bad Gateway",
		},
		"a redirect isn't followed": {
			header: "Location", value: "/elsewhere", status: 302, wantError: "telltaledns answered 302: Found",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			client := newClient(t, false, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/elsewhere" {
					t.Error("the redirect was followed")
				}
				if test.header != "" {
					w.Header().Set(test.header, test.value)
				}
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			})
			_, err := client.Delete(context.Background(), "a.example.com", "")
			if err == nil || err.Error() != test.wantError {
				t.Fatalf("got error %v, want %s", err, test.wantError)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) || StatusOf(err) != test.status || apiErr.RetryAfter != test.retryAfter {
				t.Errorf("got %+v", apiErr)
			}
		})
	}
}

func TestNewRejectsBadURLs(t *testing.T) {
	for _, url := range []string{"", "192.0.2.1:8053", "ftp://192.0.2.1", "http://"} {
		if _, err := New(Options{Reason: "test", URL: url, Token: func() (string, error) { return "", nil }, HTTPClient: http.DefaultClient}); err == nil {
			t.Errorf("%q was accepted", url)
		}
	}
}
