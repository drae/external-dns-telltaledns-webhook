package dnsweaver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/drae/external-dns-telltaledns-webhook/internal/provider"
	"github.com/drae/external-dns-telltaledns-webhook/internal/telltale"
)

type fake struct {
	names map[string][]telltale.Record
	err   error
}

func (f *fake) Names(context.Context) ([]telltale.Name, error) {
	var out []telltale.Name
	for name, records := range f.names {
		out = append(out, telltale.Name{Name: name, Records: records})
	}
	return out, f.err
}

func (f *fake) Edit(_ context.Context, name string, edit provider.EditFunc) error {
	if f.err != nil {
		return f.err
	}
	records, err := edit(f.names[name])
	if err == nil {
		f.names[name] = records
	}
	return err
}

func (f *fake) has(name string) string {
	var out []string
	for _, rec := range f.names[name] {
		out = append(out, rec.Type+" "+rec.Value)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func call(f *fake, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	New(f, []string{"192.0.2.10", "2001:DB8::10"}).ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func TestChanges(t *testing.T) {
	const mine, theirs = "192.0.2.10", "192.0.2.99"
	a := func(value string) telltale.Record { return telltale.Record{Type: "A", Value: value} }
	owner := func(id string) telltale.Record {
		return telltale.Record{Type: "TXT", Value: "heritage=dnsweaver,instance=" + id}
	}
	for name, tc := range map[string]struct {
		before             []telltale.Record
		host, method, path string
		body               string
		status             int
		after              string
	}{
		"create":                  {nil, "app.example.com", "POST", "/create", `"type":"A","value":"192.0.2.10","ttl":300`, 204, "A 192.0.2.10"},
		"create again":            {[]telltale.Record{a(mine)}, "app.example.com", "POST", "/create", `"type":"A","value":"192.0.2.10"`, 204, "A 192.0.2.10"},
		"create IPv6":             {[]telltale.Record{a(mine)}, "app.example.com", "POST", "/create", `"type":"AAAA","value":"2001:db8:0::10"`, 204, "A 192.0.2.10, AAAA 2001:db8::10"},
		"create ownership":        {nil, "_dnsweaver.app.example.com", "POST", "/create", `"type":"TXT","value":"heritage=dnsweaver,instance=a"`, 204, "TXT heritage=dnsweaver,instance=a"},
		"create on a taken name":  {[]telltale.Record{a(theirs)}, "app.example.com", "POST", "/create", `"type":"A","value":"192.0.2.10"`, 409, "A 192.0.2.99"},
		"create to elsewhere":     {nil, "app.example.com", "POST", "/create", `"type":"A","value":"192.0.2.99"`, 403, ""},
		"create other text":       {nil, "app.example.com", "POST", "/create", `"type":"TXT","value":"v=spf1 -all"`, 403, ""},
		"create A for ownership":  {nil, "_dnsweaver.app.example.com", "POST", "/create", `"type":"A","value":"192.0.2.10"`, 403, ""},
		"create unsupported type": {nil, "app.example.com", "POST", "/create", `"type":"MX","value":"10 mx.example.com"`, 400, ""},
		"delete":                  {[]telltale.Record{a(mine)}, "app.example.com", "DELETE", "/delete", `"type":"A","value":"192.0.2.10"`, 204, ""},
		"delete someone else's":   {[]telltale.Record{a(theirs)}, "app.example.com", "DELETE", "/delete", `"type":"A","value":"192.0.2.99"`, 403, "A 192.0.2.99"},
		"delete what's gone":      {[]telltale.Record{a(theirs)}, "app.example.com", "DELETE", "/delete", `"type":"A","value":"192.0.2.10"`, 404, "A 192.0.2.99"},
		"delete one of two marks": {[]telltale.Record{owner("a"), owner("b")}, "_dnsweaver.app.example.com", "DELETE", "/delete", `"type":"TXT","value":"heritage=dnsweaver,instance=a"`, 204, "TXT heritage=dnsweaver,instance=b"},
		"update":                  {[]telltale.Record{owner("a")}, "_dnsweaver.app.example.com", "PUT", "/update", `"type":"TXT","old_value":"heritage=dnsweaver,instance=a","new_value":"heritage=dnsweaver,instance=c"`, 204, "TXT heritage=dnsweaver,instance=c"},
		"update someone else's":   {[]telltale.Record{a(theirs)}, "app.example.com", "PUT", "/update", `"type":"A","old_value":"192.0.2.99","new_value":"192.0.2.10"`, 403, "A 192.0.2.99"},
		"nonsense":                {nil, "app.example.com", "POST", "/create", `"ttl":"x"`, 400, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fake{names: map[string][]telltale.Record{tc.host: tc.before}}
			w := call(f, tc.method, tc.path, `{"hostname":"`+tc.host+`",`+tc.body+`}`)
			if w.Code != tc.status {
				t.Errorf("status %d, want %d: %s", w.Code, tc.status, w.Body)
			}
			if got := f.has(tc.host); got != tc.after {
				t.Errorf("now [%s], want [%s]", got, tc.after)
			}
		})
	}
}

func TestList(t *testing.T) {
	ttl := uint32(60)
	f := &fake{names: map[string][]telltale.Record{"app.example.com": {
		{Type: "a", Value: "192.0.2.99", TTL: &ttl}, {Type: "MX", Value: "10 mx.example.com"},
	}}}
	var got []record
	if err := json.Unmarshal(call(f, "GET", "/list", "").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if want := []record{{"app.example.com", "A", "192.0.2.99", 60}}; !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	if body := strings.TrimSpace(call(&fake{}, "GET", "/list", "").Body.String()); body != "[]" {
		t.Errorf("no records are listed as %s", body)
	}
}

func TestErrors(t *testing.T) {
	for want, err := range map[int]error{
		http.StatusBadGateway:          errors.New("no answer"),
		http.StatusServiceUnavailable:  &telltale.APIError{Status: 429},
		http.StatusInternalServerError: &telltale.APIError{Status: 401},
		http.StatusConflict:            provider.ErrReadOnly,
		http.StatusForbidden:           provider.ErrOutsideFilter,
	} {
		w := call(&fake{err: err}, "POST", "/create", `{"hostname":"app.example.com","type":"A","value":"192.0.2.10"}`)
		if w.Code != want || !strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("%v: %d %s", err, w.Code, w.Body)
		}
	}
	if w := call(&fake{err: errors.New("no answer")}, "GET", "/ping", ""); w.Code != http.StatusBadGateway {
		t.Errorf("ping: %d", w.Code)
	}
}
