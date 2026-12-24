package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"

	"github.com/drae/external-dns-telltaledns-webhook/internal/telltale"
)

const owner = `"heritage=external-dns,external-dns/owner=default"`

// fakeTelltale behaves like the records API of TelltaleDNS 0.14: a PUT replaces
// a name, stale versions get 412, and names from config files get 409.
type fakeTelltale struct {
	mu      sync.Mutex
	version int
	names   map[string]telltale.Name
	writes  []string
	// intercept may answer a write itself. It runs without the lock held.
	intercept func(w http.ResponseWriter, r *http.Request) bool
}

func (f *fakeTelltale) set(name, source string, records ...telltale.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.version++
	f.names[name] = telltale.Name{Name: name, Source: source, Records: records}
}

func (f *fakeTelltale) get(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.names[name].Records {
		out = append(out, r.Type+" "+r.Value)
	}
	slices.Sort(out)
	return out
}

func problem(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"status":%d,"code":%q,"detail":"test"}`, status, code)
}

func (f *fakeTelltale) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer secret" {
		problem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodGet {
		if r.Header.Get("X-Telltale-Reason") == "" {
			problem(w, http.StatusBadRequest, "invalid_parameter")
			return
		}
		if f.intercept != nil && f.intercept(w, r) {
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	etag := func() { w.Header().Set("ETag", fmt.Sprintf("%q", fmt.Sprint(f.version))) }
	if r.Method == http.MethodGet {
		etag()
		_ = json.NewEncoder(w).Encode(map[string]any{"items": slices.Collect(maps.Values(f.names))})
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/v1/records/")
	existing, exists := f.names[name]
	switch {
	case exists && existing.ReadOnly():
		problem(w, http.StatusConflict, "conflict")
		return
	case r.Header.Get("If-Match") != fmt.Sprintf("%q", fmt.Sprint(f.version)):
		problem(w, http.StatusPreconditionFailed, "version_conflict")
		return
	}
	if r.Method == http.MethodDelete {
		if !exists {
			problem(w, http.StatusNotFound, "not_found")
			return
		}
		delete(f.names, name)
	} else {
		var in struct {
			Records []telltale.Record `json:"records"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		types := map[string]bool{}
		for _, record := range in.Records {
			types[record.Type] = true
		}
		if len(in.Records) == 0 || (types["CNAME"] && len(in.Records) > 1) {
			problem(w, http.StatusUnprocessableEntity, "invalid_config")
			return
		}
		f.names[name] = telltale.Name{Name: name, Source: "api", Records: in.Records}
	}
	f.writes = append(f.writes, r.Method+" "+name)
	f.version++
	etag()
	_, _ = w.Write([]byte(`{"applied":true}`))
}

func setup(t *testing.T, domains ...string) (*fakeTelltale, *Provider) {
	t.Helper()
	fake := &fakeTelltale{names: map[string]telltale.Name{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	client, err := telltale.New(telltale.Options{
		Reason:     "test",
		URL:        srv.URL,
		Token:      func() (string, error) { return "secret", nil },
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	p := New(client, endpoint.NewDomainFilter(domains))
	p.sleep = func(context.Context, time.Duration) error { return nil }
	return fake, p
}

func rec(recordType, value string) telltale.Record {
	return telltale.Record{Type: recordType, Value: value}
}

func ep(name, recordType string, targets ...string) *endpoint.Endpoint {
	return endpoint.NewEndpoint(name, recordType, targets...)
}

func want(t *testing.T, got []string, expected ...string) {
	t.Helper()
	if !slices.Equal(got, expected) {
		t.Errorf("got %q, want %q", got, expected)
	}
}

func apply(t *testing.T, p *Provider, changes *plan.Changes) {
	t.Helper()
	if err := p.ApplyChanges(t.Context(), changes); err != nil {
		t.Fatal(err)
	}
}

func TestTypesOfOneNameAreMerged(t *testing.T) {
	fake, p := setup(t)
	fake.set("app.example.com", "api", rec("MX", "10 mail.example.com"))

	apply(t, p, &plan.Changes{Create: []*endpoint.Endpoint{
		ep("app.example.com", "A", "192.0.2.1", "192.0.2.2"),
		ep("app.example.com", "AAAA", "2001:db8::1"),
	}})
	want(t, fake.get("app.example.com"), "A 192.0.2.1", "A 192.0.2.2", "AAAA 2001:db8::1", "MX 10 mail.example.com")
	want(t, fake.writes, "PUT app.example.com")

	apply(t, p, &plan.Changes{Delete: []*endpoint.Endpoint{ep("app.example.com", "AAAA", "2001:db8::1")}})
	want(t, fake.get("app.example.com"), "A 192.0.2.1", "A 192.0.2.2", "MX 10 mail.example.com")
}

func TestDeletingTheLastTypeDeletesTheName(t *testing.T) {
	fake, p := setup(t)
	fake.set("app.example.com", "api", rec("A", "192.0.2.1"))
	changes := &plan.Changes{Delete: []*endpoint.Endpoint{ep("app.example.com", "A", "192.0.2.1")}}
	apply(t, p, changes)
	apply(t, p, changes) // Already gone.
	want(t, fake.writes, "DELETE app.example.com")
}

func TestChangingTypeIsOneWrite(t *testing.T) {
	fake, p := setup(t)
	fake.set("app.example.com", "api", rec("A", "192.0.2.1"))
	apply(t, p, &plan.Changes{
		Delete: []*endpoint.Endpoint{ep("app.example.com", "A", "192.0.2.1")},
		Create: []*endpoint.Endpoint{ep("app.example.com", "CNAME", "ingress.example.com")},
	})
	want(t, fake.get("app.example.com"), "CNAME ingress.example.com")
	want(t, fake.writes, "PUT app.example.com")
}

func TestOwnershipIsWrittenFirstAndRemovedLast(t *testing.T) {
	fake, p := setup(t)
	changes := []*endpoint.Endpoint{ep("app.example.com", "A", "192.0.2.1"), ep("a-app.example.com", "TXT", owner)}
	apply(t, p, &plan.Changes{Create: changes})
	apply(t, p, &plan.Changes{Delete: []*endpoint.Endpoint{changes[1], changes[0]}})
	want(t, fake.writes, "PUT a-app.example.com", "PUT app.example.com", "DELETE app.example.com", "DELETE a-app.example.com")
}

func TestConflictingEditIsMergedNotOverwritten(t *testing.T) {
	fake, p := setup(t)
	fake.set("app.example.com", "api", rec("A", "192.0.2.1"))
	raced := false
	fake.intercept = func(http.ResponseWriter, *http.Request) bool {
		if !raced {
			raced = true
			fake.set("app.example.com", "api", rec("A", "192.0.2.1"), rec("MX", "10 mail.example.com"))
		}
		return false
	}
	apply(t, p, &plan.Changes{
		UpdateOld: []*endpoint.Endpoint{ep("app.example.com", "A", "192.0.2.1")},
		UpdateNew: []*endpoint.Endpoint{ep("app.example.com", "A", "192.0.2.9")},
	})
	want(t, fake.get("app.example.com"), "A 192.0.2.9", "MX 10 mail.example.com")
}

func TestBusyServerIsRetried(t *testing.T) {
	fake, p := setup(t)
	var slept []time.Duration
	p.sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	calls := 0
	fake.intercept = func(w http.ResponseWriter, _ *http.Request) bool {
		calls++
		if calls == 1 {
			w.Header().Set("Retry-After", "3")
			problem(w, http.StatusTooManyRequests, "rate_limited")
			return true
		}
		return false
	}
	apply(t, p, &plan.Changes{Create: []*endpoint.Endpoint{ep("app.example.com", "A", "192.0.2.1")}})
	want(t, fake.get("app.example.com"), "A 192.0.2.1")
	if !slices.Equal(slept, []time.Duration{3 * time.Second}) {
		t.Errorf("slept %v", slept)
	}
}

type busyAPI struct {
	API
	busy int
}

func (b *busyAPI) List(ctx context.Context) ([]telltale.Name, string, error) {
	if b.busy > 0 {
		b.busy--
		return nil, "", &telltale.APIError{Status: http.StatusTooManyRequests}
	}
	return b.API.List(ctx)
}

func TestBusyServerIsReadAgain(t *testing.T) {
	fake, p := setup(t)
	fake.set("app.example.com", "api", rec("A", "192.0.2.1"))
	p.api = &busyAPI{API: p.api, busy: 2}
	got, err := p.Records(t.Context())
	if err != nil || len(got) != 1 {
		t.Errorf("got %v, error %v", got, err)
	}
	p.api = &busyAPI{API: p.api, busy: maxAttempts}
	if _, err := p.Records(t.Context()); !telltale.IsBusy(err) {
		t.Errorf("got error %v", err)
	}
}

func TestRunningOutOfTimeStopsTheSync(t *testing.T) {
	fake, p := setup(t)
	calls := 0
	fake.intercept = func(w http.ResponseWriter, _ *http.Request) bool {
		calls++
		w.Header().Set("Retry-After", "3")
		problem(w, http.StatusTooManyRequests, "rate_limited")
		return true
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	err := p.ApplyChanges(ctx, &plan.Changes{Create: []*endpoint.Endpoint{
		ep("a.example.com", "A", "192.0.2.1"), ep("b.example.com", "A", "192.0.2.1"),
	}})
	if !errors.Is(err, errOutOfTime) {
		t.Errorf("got error %v", err)
	}
	if calls != 1 {
		t.Errorf("%d writes were tried, want 1", calls)
	}
}

func TestOneBadNameDoesNotStopTheOthers(t *testing.T) {
	fake, p := setup(t)
	fake.set("bad.example.com", "api", rec("MX", "10 mail.example.com"))
	err := p.ApplyChanges(t.Context(), &plan.Changes{Create: []*endpoint.Endpoint{
		ep("bad.example.com", "CNAME", "ingress.example.com"), // Can't share a name with the MX record.
		ep("good.example.com", "A", "192.0.2.1"),
	}})
	if telltale.StatusOf(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "bad.example.com") {
		t.Errorf("got error %v", err)
	}
	want(t, fake.get("good.example.com"), "A 192.0.2.1")
	want(t, fake.get("bad.example.com"), "MX 10 mail.example.com")
}

func TestRejectedTokenStopsAtOnce(t *testing.T) {
	fake, p := setup(t)
	calls := 0
	fake.intercept = func(w http.ResponseWriter, _ *http.Request) bool {
		calls++
		problem(w, http.StatusForbidden, "forbidden")
		return true
	}
	err := p.ApplyChanges(t.Context(), &plan.Changes{Create: []*endpoint.Endpoint{
		ep("a.example.com", "A", "192.0.2.1"), ep("b.example.com", "A", "192.0.2.1"),
	}})
	if err == nil || calls != 1 {
		t.Errorf("got error %v after %d calls", err, calls)
	}
}

func TestConfigFileNamesAreVisibleButNeverWritten(t *testing.T) {
	fake, p := setup(t)
	fake.set("fixed.example.com", "file", rec("A", "192.0.2.9"))
	endpoints, err := p.Records(t.Context())
	if err != nil || len(endpoints) != 1 {
		t.Fatalf("got %v, %v", endpoints, err)
	}
	apply(t, p, &plan.Changes{Create: []*endpoint.Endpoint{ep("fixed.example.com", "A", "192.0.2.1")}})
	if len(fake.writes) != 0 {
		t.Errorf("wrote %q", fake.writes)
	}
}

func TestDomainFilter(t *testing.T) {
	fake, p := setup(t, "example.com")
	fake.set("app.example.org", "api", rec("A", "192.0.2.1"))
	fake.set("app.example.com", "api", rec("A", "192.0.2.1"))
	endpoints, err := p.Records(t.Context())
	if err != nil || len(endpoints) != 1 || endpoints[0].DNSName != "app.example.com" {
		t.Errorf("got %v, %v", endpoints, err)
	}
	apply(t, p, &plan.Changes{Delete: []*endpoint.Endpoint{ep("app.example.org", "A", "192.0.2.1")}})
	want(t, fake.get("app.example.org"), "A 192.0.2.1")
}

func TestAdjustEndpointsDropsWhatCannotBeStored(t *testing.T) {
	_, p := setup(t)
	policy := ep("app.example.com", "A", "192.0.2.1")
	policy.SetIdentifier = "eu"
	got, err := p.AdjustEndpoints([]*endpoint.Endpoint{
		nil, policy, ep("sub.example.com", "NS", "ns1.example.com"), ep("ok.example.com", "A", "192.0.2.1"),
	})
	if err != nil || len(got) != 1 || got[0].DNSName != "ok.example.com" {
		t.Errorf("got %v, %v", got, err)
	}
}

// After a sync, the plan ExternalDNS makes from Records and AdjustEndpoints must be empty.
func TestSecondSyncChangesNothing(t *testing.T) {
	_, p := setup(t)
	desired := func() []*endpoint.Endpoint {
		upper := &endpoint.Endpoint{DNSName: "Alias.Example.com.", RecordType: "CNAME", Targets: endpoint.Targets{"Ingress.Example.com."}}
		endpoints, err := p.AdjustEndpoints([]*endpoint.Endpoint{
			ep("app.example.com", "A", "192.0.2.2", "192.0.2.1"),
			ep("app.example.com", "AAAA", "2001:DB8:0:0::1"),
			endpoint.NewEndpointWithTTL("ttl.example.com", "A", 120, "192.0.2.1"),
			ep("*.wild.example.com", "A", "192.0.2.1"),
			ep("example.com", "MX", "10 mail.example.com"),
			ep("_sip._udp.example.com", "SRV", "0 5 5060 pbx.example.com."),
			ep("text.example.com", "TXT", `"quoted text"`),
			upper,
		})
		if err != nil {
			t.Fatal(err)
		}
		return endpoints
	}
	calculate := func() *plan.Changes {
		current, err := p.Records(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return (&plan.Plan{
			Current: current, Desired: desired(), Policies: []plan.Policy{&plan.SyncPolicy{}},
			ManagedRecords: supported,
		}).Calculate().Changes
	}
	first := calculate()
	if len(first.Create) != 8 {
		t.Fatalf("first sync creates %d record sets, want 8", len(first.Create))
	}
	apply(t, p, first)
	if second := calculate(); second.HasChanges() {
		t.Errorf("second sync isn't empty: create %v, update %v to %v, delete %v", second.Create, second.UpdateOld, second.UpdateNew, second.Delete)
	}
}

func TestNormalizeValue(t *testing.T) {
	for _, tc := range []struct{ recordType, in, want string }{
		{"AAAA", "2001:DB8:0:0:0:0:0:1", "2001:db8::1"},
		{"A", "not-an-ip", "not-an-ip"},
		{"CNAME", "Host.Example.COM.", "host.example.com"},
		{"MX", "10  Mail.Example.com.", "10 mail.example.com"},
		{"SRV", "0 5 5060 PBX.example.com", "0 5 5060 pbx.example.com."},
		{"TXT", owner, strings.Trim(owner, `"`)},
		{"TXT", `"one" "two"`, `"one" "two"`},
		{"TXT", `"`, `"`},
		{"TXT", "Plain Text", "Plain Text"},
	} {
		if got := NormalizeValue(tc.recordType, tc.in); got != tc.want {
			t.Errorf("%s %q: got %q, want %q", tc.recordType, tc.in, got, tc.want)
		}
	}
}

func TestEdit(t *testing.T) {
	set := func([]telltale.Record) ([]telltale.Record, error) {
		return []telltale.Record{{Type: "A", Value: "192.0.2.10"}}, nil
	}
	fake, p := setup(t, "example.com")
	fake.set("fixed.example.com", telltale.SourceFile, telltale.Record{Type: "A", Value: "192.0.2.99"})
	fake.set("other.example.org", "api", telltale.Record{Type: "A", Value: "192.0.2.99"})
	if err := p.Edit(t.Context(), "App.example.com.", set); err != nil {
		t.Fatal(err)
	}
	if got := fake.get("app.example.com"); !slices.Equal(got, []string{"A 192.0.2.10"}) {
		t.Errorf("got %v", got)
	}
	if err := p.Edit(t.Context(), "fixed.example.com", set); !errors.Is(err, ErrReadOnly) {
		t.Errorf("a name from a config file: %v", err)
	}
	if err := p.Edit(t.Context(), "other.example.org", set); !errors.Is(err, ErrOutsideFilter) {
		t.Errorf("a name outside the filter: %v", err)
	}
	names, err := p.Names(t.Context())
	if err != nil || len(names) != 2 {
		t.Errorf("got %v, %v", names, err)
	}
}
