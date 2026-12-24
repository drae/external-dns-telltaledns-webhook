// Package dnsweaver answers the requests of DNSWeaver's webhook provider.
//
// It keeps no state. DNSWeaver marks the names it owns with TXT records, and
// reads them back through /list when it starts.
package dnsweaver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/drae/external-dns-telltaledns-webhook/internal/provider"
	"github.com/drae/external-dns-telltaledns-webhook/internal/telltale"
)

const maxBodyBytes = 1 << 20

// ownershipPrefixes start the names of the TXT records DNSWeaver keeps for itself.
var ownershipPrefixes = []string{"_dnsweaver.", "_dnsweaver-state.", "_dw-p."}

// Records is the part of the provider the handler needs.
type Records interface {
	Names(ctx context.Context) ([]telltale.Name, error)
	Edit(ctx context.Context, name string, edit provider.EditFunc) error
}

// record is one record in the spelling of DNSWeaver.
type record struct {
	Hostname string `json:"hostname"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      uint32 `json:"ttl,omitempty"`
}

type update struct {
	Hostname string `json:"hostname"`
	Type     string `json:"type"`
	OldValue string `json:"old_value"`
	NewValue string `json:"new_value"`
	TTL      uint32 `json:"ttl"`
}

// refusal is an error DNSWeaver shouldn't retry.
type refusal struct {
	status int
	reason string
}

func (r *refusal) Error() string { return r.reason }

func refuse(status int, format string, args ...any) error {
	return &refusal{status: status, reason: fmt.Sprintf(format, args...)}
}

type handler struct {
	records Records
	targets []string
}

// New returns the handler DNSWeaver talks to. Names may only point at targets.
func New(records Records, targets []string) http.Handler {
	h := &handler{records: records}
	for _, target := range targets {
		// An address has one spelling, and a hostname is compared like a CNAME target.
		h.targets = append(h.targets, provider.NormalizeValue("CNAME", provider.NormalizeValue("A", target)))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", h.ping)
	mux.HandleFunc("GET /list", h.list)
	mux.HandleFunc("POST /create", h.create)
	mux.HandleFunc("PUT /update", h.update)
	mux.HandleFunc("DELETE /delete", h.remove)
	return mux
}

func (h *handler) ping(w http.ResponseWriter, r *http.Request) {
	if _, err := h.records.Names(r.Context()); err != nil {
		fail(w, r, "", err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// list returns every record DNSWeaver can handle, whoever made it, so that it
// sees which names are taken.
func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	names, err := h.records.Names(r.Context())
	if err != nil {
		fail(w, r, "", err)
		return
	}
	out := []record{}
	for _, name := range names {
		for _, rec := range name.Records {
			item := record{Hostname: name.Name, Type: strings.ToUpper(rec.Type)}
			if !supported(item.Type) {
				continue
			}
			item.Value = provider.NormalizeValue(item.Type, rec.Value)
			if rec.TTL != nil {
				item.TTL = *rec.TTL
			}
			out = append(out, item)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	var in record
	if !decode(w, r, &in) {
		return
	}
	h.edit(w, r, in.Hostname, in.Type, []string{in.Value}, func(current []telltale.Record, recordType string, values []string) ([]telltale.Record, error) {
		return h.put(current, recordType, values[0], in.TTL)
	})
}

func (h *handler) update(w http.ResponseWriter, r *http.Request) {
	var in update
	if !decode(w, r, &in) {
		return
	}
	h.edit(w, r, in.Hostname, in.Type, []string{in.OldValue, in.NewValue}, func(current []telltale.Record, recordType string, values []string) ([]telltale.Record, error) {
		return h.put(without(current, recordType, values[0]), recordType, values[1], in.TTL)
	})
}

func (h *handler) remove(w http.ResponseWriter, r *http.Request) {
	var in record
	if !decode(w, r, &in) {
		return
	}
	h.edit(w, r, in.Hostname, in.Type, []string{in.Value}, func(current []telltale.Record, recordType string, values []string) ([]telltale.Record, error) {
		left := without(current, recordType, values[0])
		if len(left) == len(current) {
			return nil, refuse(http.StatusNotFound, "there is no such record")
		}
		return left, nil
	})
}

func (h *handler) edit(w http.ResponseWriter, r *http.Request, name, recordType string, values []string,
	edit func(current []telltale.Record, recordType string, values []string) ([]telltale.Record, error),
) {
	recordType = strings.ToUpper(recordType)
	var err error
	for i, value := range values {
		values[i] = provider.NormalizeValue(recordType, value)
		err = errors.Join(err, h.allowed(name, recordType, values[i]))
	}
	if err == nil {
		err = h.records.Edit(r.Context(), name, func(current []telltale.Record) ([]telltale.Record, error) {
			return edit(current, recordType, values)
		})
	}
	if err != nil {
		fail(w, r, name, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// allowed limits DNSWeaver to its own kind of records: names that point at one
// of the targets, and its ownership records.
func (h *handler) allowed(name, recordType, value string) error {
	ownership := slices.ContainsFunc(ownershipPrefixes, func(prefix string) bool {
		return strings.HasPrefix(strings.ToLower(name), prefix)
	})
	switch {
	case !supported(recordType):
		return refuse(http.StatusBadRequest, "%s records aren't supported", recordType)
	case ownership != (recordType == "TXT"):
		return refuse(http.StatusForbidden, "TXT records are only for ownership, and ownership only for TXT records")
	case !ownership && !slices.Contains(h.targets, value):
		return refuse(http.StatusForbidden, "%s isn't one of DNSWEAVER_TARGETS", value)
	}
	return nil
}

// put adds a record. A name that points anywhere else belongs to someone else.
func (h *handler) put(current []telltale.Record, recordType, value string, ttl uint32) ([]telltale.Record, error) {
	out := without(current, recordType, value)
	if recordType != "TXT" {
		for _, rec := range out {
			existing := strings.ToUpper(rec.Type)
			if pointsSomewhere(existing) && !slices.Contains(h.targets, provider.NormalizeValue(existing, rec.Value)) {
				return nil, refuse(http.StatusConflict, "the name already points at %s", rec.Value)
			}
		}
	}
	added := telltale.Record{Type: recordType, Value: value}
	if ttl > 0 {
		added.TTL = &ttl
	}
	return append(out, added), nil
}

func without(records []telltale.Record, recordType, value string) []telltale.Record {
	return slices.DeleteFunc(slices.Clone(records), func(rec telltale.Record) bool {
		return strings.EqualFold(rec.Type, recordType) && provider.NormalizeValue(recordType, rec.Value) == value
	})
}

func pointsSomewhere(recordType string) bool {
	return recordType == "A" || recordType == "AAAA" || recordType == "CNAME"
}

func supported(recordType string) bool { return pointsSomewhere(recordType) || recordType == "TXT" }

func decode(w http.ResponseWriter, r *http.Request, into any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(into); err != nil {
		fail(w, r, "", refuse(http.StatusBadRequest, "invalid request: %v", err))
		return false
	}
	return true
}

// fail answers in DNSWeaver's error format. It retries 502 and 503 right away,
// and anything else in its next round.
func fail(w http.ResponseWriter, r *http.Request, name string, err error) {
	status := http.StatusInternalServerError
	if refused, ok := errors.AsType[*refusal](err); ok {
		status = refused.status
	} else {
		switch {
		case errors.Is(err, provider.ErrReadOnly):
			status = http.StatusConflict
		case errors.Is(err, provider.ErrOutsideFilter):
			status = http.StatusForbidden
		case telltale.IsBusy(err):
			status = http.StatusServiceUnavailable
		case telltale.StatusOf(err) == 0:
			status = http.StatusBadGateway
		}
	}
	if status != http.StatusNotFound {
		log.Warnf("%s %s: %v", strings.TrimPrefix(r.URL.Path, "/"), name, err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
