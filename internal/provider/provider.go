// Package provider implements the ExternalDNS provider interface on top of
// TelltaleDNS local records.
package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"

	"github.com/drae/external-dns-telltaledns-webhook/internal/telltale"
)

const (
	// applyTimeout bounds one call from ExternalDNS. By default ExternalDNS waits 15 seconds, and
	// exits when that runs out. A sync that stops earlier with an error is simply
	// continued by the next one. TelltaleDNS limits how fast it accepts writes,
	// so a large first sync does need several rounds.
	applyTimeout  = 12 * time.Second
	maxAttempts   = 5
	maxRetryDelay = 10 * time.Second
)

// ErrReadOnly means a name is defined in the TelltaleDNS config files.
var ErrReadOnly = errors.New("defined in the TelltaleDNS config files")

// ErrOutsideFilter means a name isn't one this provider manages.
var ErrOutsideFilter = errors.New("outside the domain filter")

// errOutOfTime means a sync has to stop before it's finished.
var errOutOfTime = errors.New("out of time")

// API is the part of TelltaleDNS the provider needs.
type API interface {
	List(ctx context.Context) ([]telltale.Name, string, error)
	Put(ctx context.Context, name string, records []telltale.Record, version string) (string, error)
	Delete(ctx context.Context, name, version string) (string, error)
}

// Provider manages TelltaleDNS local names for ExternalDNS.
type Provider struct {
	api    API
	filter *endpoint.DomainFilter
	// mu keeps two syncs from interleaving.
	mu sync.Mutex
	// sleep is replaced in tests.
	sleep func(ctx context.Context, d time.Duration) error
}

// New returns a provider for the names that match filter.
func New(api API, filter *endpoint.DomainFilter) *Provider {
	return &Provider{api: api, filter: filter, sleep: sleep}
}

// GetDomainFilter returns the names this provider manages.
func (p *Provider) GetDomainFilter() endpoint.DomainFilterInterface { return p.filter }

// Records returns the local names TelltaleDNS holds. Names from its config
// files are included: ExternalDNS then sees that they exist without an owner,
// and leaves them alone.
func (p *Provider) Records(ctx context.Context) ([]*endpoint.Endpoint, error) {
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()
	names, _, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	endpoints := []*endpoint.Endpoint{}
	for _, name := range names {
		if p.filter.Match(normalizeName(name.Name)) {
			endpoints = append(endpoints, toEndpoints(name)...)
		}
	}
	log.Debugf("TelltaleDNS holds %d record sets in %d names", len(endpoints), len(names))
	return endpoints, nil
}

// AdjustEndpoints rewrites the wanted endpoints to what TelltaleDNS can store,
// spelled the way Records returns them, so that a finished sync plans no more changes.
func (p *Provider) AdjustEndpoints(endpoints []*endpoint.Endpoint) ([]*endpoint.Endpoint, error) {
	out := make([]*endpoint.Endpoint, 0, len(endpoints))
	for _, ep := range endpoints {
		if ep == nil {
			continue
		}
		if !slices.Contains(supported, ep.RecordType) {
			log.Warnf("Ignoring %s: TelltaleDNS has no local %s records", ep.DNSName, ep.RecordType)
			continue
		}
		if ep.SetIdentifier != "" {
			log.Warnf("Ignoring %s %s: routing policies (set identifier %q) aren't supported", ep.DNSName, ep.RecordType, ep.SetIdentifier)
			continue
		}
		ep.DNSName = normalizeName(ep.DNSName)
		ep.ProviderSpecific = nil
		ep.Targets = normalizeTargets(ep.RecordType, ep.Targets)
		if ep.RecordType == endpoint.RecordTypeCNAME && len(ep.Targets) > 1 {
			log.Warnf("%s has several CNAME targets, using %s", ep.DNSName, ep.Targets[0])
			ep.Targets = ep.Targets[:1]
		}
		out = append(out, ep)
	}
	return out, nil
}

// change is what a sync does to one name. TelltaleDNS replaces a name's
// records as a whole, while ExternalDNS plans each record type on its own.
type change struct {
	name   string
	remove map[string]bool
	add    map[string][]telltale.Record
	// edit replaces remove and add when it's set.
	edit EditFunc
}

// EditFunc turns the records a name has into the ones it should have. It may
// run more than once, and an error leaves the name as it is.
type EditFunc func(current []telltale.Record) ([]telltale.Record, error)

// apply returns the records the name should have. Types the change doesn't
// mention are kept, whoever made them.
func (c *change) apply(current []telltale.Record) ([]telltale.Record, error) {
	if c.edit != nil {
		return c.edit(current)
	}
	var out []telltale.Record
	for _, record := range current {
		recordType := strings.ToUpper(record.Type)
		if _, replaced := c.add[recordType]; !replaced && !c.remove[recordType] {
			out = append(out, record)
		}
	}
	for _, recordType := range supported {
		out = append(out, c.add[recordType]...)
	}
	return out, nil
}

// order sorts changes so that an interrupted sync never leaves a record
// without its ownership record: ownership goes in first and comes out last.
func (c *change) order() int {
	_, addsTXT := c.add[endpoint.RecordTypeTXT]
	switch {
	case addsTXT:
		return 0
	case len(c.add) == 0 && c.remove[endpoint.RecordTypeTXT]:
		return 2
	default:
		return 1
	}
}

func (p *Provider) group(changes *plan.Changes) []*change {
	byName := map[string]*change{}
	var ordered []*change
	get := func(ep *endpoint.Endpoint) *change {
		name := normalizeName(ep.DNSName)
		if !p.filter.Match(name) {
			log.Warnf("Ignoring a change to %s: it's outside the domain filter", name)
			return nil
		}
		c, ok := byName[name]
		if !ok {
			c = &change{name: name, remove: map[string]bool{}, add: map[string][]telltale.Record{}}
			byName[name] = c
			ordered = append(ordered, c)
		}
		return c
	}
	for _, ep := range slices.Concat(changes.Delete, changes.UpdateOld) {
		if c := get(ep); c != nil {
			c.remove[ep.RecordType] = true
		}
	}
	for _, ep := range slices.Concat(changes.UpdateNew, changes.Create) {
		if c := get(ep); c != nil {
			c.add[ep.RecordType] = append(c.add[ep.RecordType], toRecords(ep)...)
		}
	}
	slices.SortStableFunc(ordered, func(a, b *change) int { return a.order() - b.order() })
	return ordered
}

// state is the last known content of TelltaleDNS.
type state struct {
	names   map[string]telltale.Name
	version string
}

func (p *Provider) list(ctx context.Context) ([]telltale.Name, string, error) {
	for attempt := 1; ; attempt++ {
		names, version, err := p.api.List(ctx)
		if err == nil {
			return names, version, nil
		}
		if attempt == maxAttempts || !telltale.IsBusy(err) {
			return nil, "", fmt.Errorf("listing records: %w", err)
		}
		if err := p.wait(ctx, "listing records", err); err != nil {
			return nil, "", err
		}
	}
}

// wait sleeps for as long as a busy TelltaleDNS asks for. It fails right away
// when that would take longer than the sync may last.
func (p *Provider) wait(ctx context.Context, what string, busy error) error {
	var delay time.Duration
	if apiErr, ok := errors.AsType[*telltale.APIError](busy); ok {
		delay = apiErr.RetryAfter
	}
	delay = min(max(delay, time.Second), maxRetryDelay)
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
		return errors.Join(errOutOfTime, busy)
	}
	log.Debugf("%s: TelltaleDNS is busy, trying again in %s", what, delay)
	if err := p.sleep(ctx, delay); err != nil {
		return errors.Join(busy, err)
	}
	return nil
}

func (p *Provider) load(ctx context.Context) (*state, error) {
	names, version, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	s := &state{names: make(map[string]telltale.Name, len(names)), version: version}
	for _, name := range names {
		s.names[normalizeName(name.Name)] = name
	}
	return s, nil
}

// ApplyChanges applies a plan, one name at a time. One name's failure doesn't
// stop the others, except when none could succeed.
func (p *Provider) ApplyChanges(ctx context.Context, changes *plan.Changes) error {
	if changes == nil || !changes.HasChanges() {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()

	current, err := p.load(ctx)
	if err != nil {
		return err
	}
	var failed []error
	todo := p.group(changes)
	for i, c := range todo {
		err := p.applyOne(ctx, current, c)
		if errors.Is(err, ErrReadOnly) {
			log.Warnf("Skipping %s: it's %v", c.name, err)
			continue
		}
		if err == nil {
			continue
		}
		if ctx.Err() != nil || errors.Is(err, errOutOfTime) {
			failed = append(failed, fmt.Errorf("stopped after %d of %d names, the next sync continues: %w", i, len(todo), err))
			break
		}
		err = fmt.Errorf("%s: %w", c.name, err)
		failed = append(failed, err)
		if status := telltale.StatusOf(err); status == 0 || status == http.StatusUnauthorized || status == http.StatusForbidden {
			break
		}
	}
	return errors.Join(failed...)
}

// Names returns the local names that match the domain filter.
func (p *Provider) Names(ctx context.Context) ([]telltale.Name, error) {
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()
	names, _, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(names, func(n telltale.Name) bool { return !p.filter.Match(normalizeName(n.Name)) }), nil
}

// Edit changes the records of one name.
func (p *Provider) Edit(ctx context.Context, name string, edit EditFunc) error {
	name = normalizeName(name)
	if name == "" || !p.filter.Match(name) {
		return ErrOutsideFilter
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()
	current, err := p.load(ctx)
	if err != nil {
		return err
	}
	return p.applyOne(ctx, current, &change{name: name, edit: edit})
}

func (p *Provider) applyOne(ctx context.Context, current *state, c *change) error {
	for attempt := 1; ; attempt++ {
		err := p.write(ctx, current, c)
		if err == nil {
			return nil
		}
		switch {
		case attempt == maxAttempts:
			return err
		case telltale.StatusOf(err) == http.StatusPreconditionFailed:
			// Someone else changed the configuration. Merge again with what's there now.
			log.Debugf("%s: the TelltaleDNS configuration changed, reading it again", c.name)
			fresh, err := p.load(ctx)
			if err != nil {
				return err
			}
			*current = *fresh
		case telltale.IsBusy(err):
			if err := p.wait(ctx, c.name, err); err != nil {
				return err
			}
		default:
			return err
		}
	}
}

func (p *Provider) write(ctx context.Context, current *state, c *change) error {
	existing, exists := current.names[c.name]
	if exists && existing.ReadOnly() {
		return ErrReadOnly
	}
	wanted, err := c.apply(existing.Records)
	if err != nil {
		return err
	}
	var version string
	switch {
	case len(wanted) == 0 && !exists, exists && sameRecords(existing.Records, wanted):
		return nil
	case len(wanted) == 0:
		version, err = p.api.Delete(ctx, c.name, current.version)
		if telltale.StatusOf(err) == http.StatusNotFound {
			err = nil
		}
		if err == nil {
			delete(current.names, c.name)
			log.Infof("Deleted %s", c.name)
		}
	default:
		version, err = p.api.Put(ctx, c.name, wanted, current.version)
		if err == nil {
			current.names[c.name] = telltale.Name{Name: c.name, Records: wanted}
			log.Infof("Set %s to %s", c.name, describe(wanted))
		}
	}
	if err == nil && version != "" {
		current.version = version
	}
	return err
}

func describe(records []telltale.Record) string {
	parts := make([]string, 0, len(records))
	for _, record := range records {
		parts = append(parts, record.Type+" "+record.Value)
	}
	return strings.Join(parts, ", ")
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
