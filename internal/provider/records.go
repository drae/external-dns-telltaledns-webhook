package provider

import (
	"net/netip"
	"slices"
	"strings"

	"sigs.k8s.io/external-dns/endpoint"

	"github.com/drae/external-dns-telltaledns-webhook/internal/telltale"
)

// supported lists the record types TelltaleDNS can hold for a local name.
var supported = []string{
	endpoint.RecordTypeA,
	endpoint.RecordTypeAAAA,
	endpoint.RecordTypeCNAME,
	endpoint.RecordTypeMX,
	endpoint.RecordTypePTR,
	endpoint.RecordTypeSRV,
	endpoint.RecordTypeTXT,
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// normalizeValue gives a record value one spelling, so that a value read back
// from TelltaleDNS equals the one ExternalDNS asked for.
func normalizeValue(recordType, value string) string {
	switch recordType {
	case endpoint.RecordTypeA, endpoint.RecordTypeAAAA:
		if addr, err := netip.ParseAddr(value); err == nil {
			return addr.String()
		}
	case endpoint.RecordTypeCNAME, endpoint.RecordTypePTR:
		return normalizeName(value)
	case endpoint.RecordTypeMX, endpoint.RecordTypeSRV:
		fields := strings.Fields(value)
		if len(fields) > 0 {
			host := normalizeName(fields[len(fields)-1])
			if recordType == endpoint.RecordTypeSRV {
				// ExternalDNS rejects an SRV target without the final dot.
				host += "."
			}
			fields[len(fields)-1] = host
		}
		return strings.Join(fields, " ")
	case endpoint.RecordTypeTXT:
		return unquote(value)
	}
	return value
}

// unquote removes the quotes around a TXT value. ExternalDNS writes its
// ownership records with them, and TelltaleDNS would serve them as part of the
// text. A value made of several quoted strings is left alone.
func unquote(value string) string {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return value
	}
	if inner := value[1 : len(value)-1]; !strings.Contains(inner, `"`) {
		return inner
	}
	return value
}

func normalizeTargets(recordType string, targets []string) []string {
	out := make([]string, 0, len(targets))
	for _, target := range targets {
		out = append(out, normalizeValue(recordType, target))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// toEndpoints turns a local name into one endpoint for each record type.
func toEndpoints(name telltale.Name) []*endpoint.Endpoint {
	values := map[string][]string{}
	ttls := map[string]uint32{}
	for _, record := range name.Records {
		recordType := strings.ToUpper(record.Type)
		values[recordType] = append(values[recordType], record.Value)
		if record.TTL != nil && ttls[recordType] == 0 {
			ttls[recordType] = *record.TTL
		}
	}
	var out []*endpoint.Endpoint
	for _, recordType := range supported {
		if len(values[recordType]) == 0 {
			continue
		}
		out = append(out, &endpoint.Endpoint{
			DNSName:    normalizeName(name.Name),
			RecordType: recordType,
			RecordTTL:  endpoint.TTL(ttls[recordType]),
			Targets:    normalizeTargets(recordType, values[recordType]),
			Labels:     endpoint.NewLabels(),
		})
	}
	return out
}

// toRecords turns an endpoint into TelltaleDNS records. An unset TTL stays
// unset, so that TelltaleDNS uses its own default.
func toRecords(ep *endpoint.Endpoint) []telltale.Record {
	var ttl *uint32
	if ep.RecordTTL.IsConfigured() {
		value := uint32(min(int64(ep.RecordTTL), 1<<31-1)) //nolint:gosec // Bounded by min, and positive when configured.
		ttl = &value
	}
	var out []telltale.Record
	for _, value := range normalizeTargets(ep.RecordType, ep.Targets) {
		out = append(out, telltale.Record{Type: ep.RecordType, Value: value, TTL: ttl})
	}
	return out
}

func sameRecords(a, b []telltale.Record) bool {
	return slices.Equal(recordKeys(a), recordKeys(b))
}

type recordKey struct {
	recordType, value string
	ttl               int64
}

func recordKeys(records []telltale.Record) []recordKey {
	keys := make([]recordKey, 0, len(records))
	for _, record := range records {
		key := recordKey{recordType: strings.ToUpper(record.Type), value: record.Value, ttl: -1}
		if record.TTL != nil {
			key.ttl = int64(*record.TTL)
		}
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b recordKey) int {
		if c := strings.Compare(a.recordType, b.recordType); c != 0 {
			return c
		}
		if c := strings.Compare(a.value, b.value); c != 0 {
			return c
		}
		return int(a.ttl - b.ttl)
	})
	return keys
}
