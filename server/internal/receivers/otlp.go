package receivers

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/store"
)

// The OpenTelemetry receivers (v1.3, requirement 21d; docs/siem.md): OTLP over HTTP, its JSON encoding, each event a
// log record, with the headers the receiver wants (an API key) kept as the server's secret.

// Header is a header an OpenTelemetry receiver gets with each request, as its administrators gave it.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// MaxHeaders is the most headers an OpenTelemetry receiver has.
const MaxHeaders = 10

// refusedHeaders are the headers an administrator doesn't set: those of HTTP itself, which the server sets, and those
// that name a tenant or a client to a proxy or a store in front (Loki's X-Scope-OrgID: the server's own Loki, reached as
// a private target, would take another company's tenant).
var refusedHeaders = []string{"host", "content-length", "content-type", "content-encoding", "transfer-encoding",
	"connection", "keep-alive", "te", "trailer", "upgrade", "expect", "user-agent", "via", "forwarded", "x-real-ip",
	"x-scope-orgid"}

// ParseHeaders reads an OpenTelemetry receiver's headers from the panel's lines, "Name: value" each.
func ParseHeaders(text string) ([]Header, error) {
	var hs []Header
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, &BadError{"headers"}
		}
		hs = append(hs, Header{strings.TrimSpace(name), strings.TrimSpace(value)})
	}
	return hs, checkHeaders(hs)
}

// checkHeaders checks an OpenTelemetry receiver's headers: at most MaxHeaders, each name a token of HTTP's once, none
// of refusedHeaders (nor Proxy-* or X-Forwarded-*), each value visible ASCII (and spaces), 4096 characters at most.
func checkHeaders(hs []Header) error {
	if len(hs) > MaxHeaders {
		return &BadError{"headers"}
	}
	seen := map[string]bool{}
	for _, h := range hs {
		n := strings.ToLower(h.Name)
		if h.Name == "" || len(h.Name) > 100 || strings.ContainsFunc(h.Name, func(r rune) bool { return !tchar(r) }) || seen[n] ||
			slices.Contains(refusedHeaders, n) || strings.HasPrefix(n, "proxy-") || strings.HasPrefix(n, "x-forwarded-") ||
			h.Value == "" || len(h.Value) > 4096 || strings.ContainsFunc(h.Value, func(r rune) bool { return r != ' ' && (r < 33 || r > 126) }) {
			return &BadError{"headers"}
		}
		seen[n] = true
	}
	return nil
}

// tchar is a character of an HTTP token (RFC 9110).
func tchar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}

// checkOTLP checks an OpenTelemetry receiver's address: an https:// one as the webhooks' are, its path /v1/logs when
// it has none (OTLP's own, as OTEL_EXPORTER_OTLP_ENDPOINT gives it).
func checkOTLP(address string) (string, error) {
	address, err := alerts.CheckWebhook(address)
	if err != nil {
		return "", &BadError{"url"}
	}
	u, err := url.Parse(address)
	if err != nil {
		return "", &BadError{"url"}
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/logs"
	}
	if s := u.String(); len(s) <= 500 {
		return s, nil
	}
	return "", &BadError{"url"}
}

// AddOTLP adds an OpenTelemetry receiver of the company, for one of its administrators: its https:// address, the
// headers it gets (their values never shown again), its types, its own CA (PEM, "" for the system's roots), and
// whether it gets a client certificate, which it returns (PEM, "" for none). In the company's audit log
// (receiver.add, the headers' names only).
func AddOTLP(ctx context.Context, s *store.Store, accountID, companyID, name, address string, headers []Header, types []string, ca string,
	withCert bool, now time.Time) (id, cert string, err error) {
	if address, err = checkOTLP(address); err != nil {
		return "", "", err
	}
	if err := checkHeaders(headers); err != nil {
		return "", "", err
	}
	if headers == nil {
		headers = []Header{}
	}
	return add(ctx, s, accountID, companyID, newReceiver{kind: "otlp", name: name, url: address, audit: address, format: "json",
		types: types, ca: ca, withCert: withCert, headers: headers}, now)
}

// --- the records

// otlpRequest is OTLP's ExportLogsServiceRequest in its JSON encoding (proto3's, with OTLP's rules: the fields
// lowerCamelCase, 64-bit integers as strings, enums as numbers).
type otlpRequest struct {
	ResourceLogs []otlpResourceLogs `json:"resourceLogs"`
}

type otlpResourceLogs struct {
	Resource  otlpResource    `json:"resource"`
	ScopeLogs []otlpScopeLogs `json:"scopeLogs"`
}

type otlpResource struct {
	Attributes []otlpKV `json:"attributes"`
}

type otlpScopeLogs struct {
	Scope      otlpScope `json:"scope"`
	LogRecords []otlpLog `json:"logRecords"`
}

type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type otlpLog struct {
	TimeUnixNano         string    `json:"timeUnixNano"`
	ObservedTimeUnixNano string    `json:"observedTimeUnixNano"`
	SeverityNumber       int       `json:"severityNumber"`
	SeverityText         string    `json:"severityText"`
	Body                 otlpValue `json:"body"`
	Attributes           []otlpKV  `json:"attributes"`
}

type otlpKV struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

// otlpValue is OTLP's AnyValue: one of its fields.
type otlpValue struct {
	StringValue *string     `json:"stringValue,omitzero"`
	BoolValue   *bool       `json:"boolValue,omitzero"`
	IntValue    *string     `json:"intValue,omitzero"`
	DoubleValue *float64    `json:"doubleValue,omitzero"`
	ArrayValue  *otlpArray  `json:"arrayValue,omitzero"`
	KvlistValue *otlpKVList `json:"kvlistValue,omitzero"`
}

type otlpArray struct {
	Values []otlpValue `json:"values"`
}

type otlpKVList struct {
	Values []otlpKV `json:"values"`
}

// OTLPScopeVersion is the version of wmanager's records (the scope's version): it changes when they do.
const OTLPScopeVersion = "1"

func str(s string) otlpValue { return otlpValue{StringValue: &s} }

func integer(n int64) otlpValue {
	s := strconv.FormatInt(n, 10)
	return otlpValue{IntValue: &s}
}

// anyValue is a JSON value as OTLP's AnyValue: an object a key-value list (its null members left out), an array an
// array, an integral number an int, another a double.
func anyValue(v any) otlpValue {
	switch v := v.(type) {
	case string:
		return str(v)
	case bool:
		return otlpValue{BoolValue: &v}
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1<<53 {
			return integer(int64(v))
		}
		return otlpValue{DoubleValue: &v}
	case []any:
		a := &otlpArray{Values: []otlpValue{}}
		for _, x := range v {
			a.Values = append(a.Values, anyValue(x))
		}
		return otlpValue{ArrayValue: a}
	case map[string]any:
		l := &otlpKVList{Values: []otlpKV{}}
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range v {
				if !yield(k) {
					return
				}
			}
		}) {
			if v[k] != nil {
				l.Values = append(l.Values, otlpKV{k, anyValue(v[k])})
			}
		}
		return otlpValue{KvlistValue: l}
	}
	return otlpValue{}
}

// severityOTLP is OTLP's severity of a syslog one (docs/siem.md): warning WARN (13), notice INFO2 (10), the rest INFO (9).
func severityOTLP(sev int) (int, string) {
	switch sev {
	case sevWarning:
		return 13, "WARN"
	case sevNotice:
		return 10, "INFO2"
	}
	return 9, "INFO"
}

// otlpBody is the request of events of the company's: a resource (the server and the company), a scope (wmanager), a
// record each: its time, severity, its data as the body, and its type, kind and number as attributes.
func otlpBody(evs []Event, c Company, host string, now time.Time) ([]byte, error) {
	res := []otlpKV{{"service.name", str("wmanager-server")}, {"wmanager.company.id", str(c.ID)}, {"wmanager.company.name", str(c.Name)}}
	if host != "" {
		res = append(res, otlpKV{"host.name", str(host)})
	}
	recs := make([]otlpLog, 0, len(evs))
	for _, e := range evs {
		data := map[string]any{}
		if len(e.Data) > 0 {
			if err := json.Unmarshal(e.Data, &data); err != nil {
				data = map[string]any{}
			}
		}
		sev, _ := severity(e, data)
		n, text := severityOTLP(sev)
		name := "wmanager." + e.Type
		if e.Kind != "" {
			name += "." + e.Kind
		}
		attrs := []otlpKV{{"event.name", str(name)}, {"wmanager.event.type", str(e.Type)}}
		if e.Kind != "" {
			attrs = append(attrs, otlpKV{"wmanager.event.kind", str(e.Kind)})
		}
		if e.Seq > 0 {
			attrs = append(attrs, otlpKV{"wmanager.event.seq", integer(e.Seq)})
		}
		if e.Type == "gap" {
			attrs = append(attrs, otlpKV{"wmanager.gap.from", integer(e.From)}, otlpKV{"wmanager.gap.to", integer(e.To)})
		}
		recs = append(recs, otlpLog{TimeUnixNano: strconv.FormatInt(e.At.UnixNano(), 10),
			ObservedTimeUnixNano: strconv.FormatInt(now.UnixNano(), 10), SeverityNumber: n, SeverityText: text,
			Body: anyValue(data), Attributes: attrs})
	}
	return json.Marshal(otlpRequest{ResourceLogs: []otlpResourceLogs{{Resource: otlpResource{Attributes: res},
		ScopeLogs: []otlpScopeLogs{{Scope: otlpScope{Name: "wmanager", Version: OTLPScopeVersion}, LogRecords: recs}}}}})
}

// otlpAnswer is what an OTLP receiver answers: the records it refused of those it took (partial success).
type otlpAnswer struct {
	PartialSuccess struct {
		RejectedLogRecords jsontext.Value `json:"rejectedLogRecords"`
		ErrorMessage       string         `json:"errorMessage"`
	} `json:"partialSuccess"`
}

// otlp sends events to an OpenTelemetry receiver: a POST of OTLP's JSON with its headers, through the webhooks' client
// (public addresses only), with its own CA or client certificate when it has one. Records the receiver took in part
// aren't sent again (OTLP says so): its refusal goes to the server's log.
func (s *Sender) otlp(ctx context.Context, t target, evs []Event, test bool) error {
	if s.Client == nil {
		return errors.New("receivers: no client for the OpenTelemetry receivers")
	}
	var hs []Header
	if len(t.headers) > 0 {
		if err := json.Unmarshal(t.headers, &hs); err != nil {
			return &PostError{err}
		}
	}
	if test {
		for i := range evs {
			evs[i].Data = nil
		}
	}
	body, err := otlpBody(evs, Company{t.company, t.name}, s.Host, s.now())
	if err != nil {
		return err
	}
	client := s.Client
	if t.ca != "" || t.cert != "" {
		cfg, err := tlsConfig(t, "")
		if err != nil {
			return &PostError{err}
		}
		tr, ok := s.Client.Transport.(*http.Transport)
		if !ok {
			return errors.New("receivers: the OpenTelemetry receivers' client has no transport of its own")
		}
		tr = tr.Clone()
		tr.TLSClientConfig = cfg
		defer tr.CloseIdleConnections()
		client = &http.Client{Transport: tr, Timeout: s.Client.Timeout, CheckRedirect: s.Client.CheckRedirect}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, bytes.NewReader(body))
	if err != nil {
		return &PostError{err}
	}
	for _, h := range hs {
		req.Header.Set(h.Name, h.Value)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "wmanager-server")
	resp, err := client.Do(req)
	if err != nil {
		return &PostError{certRefused(err)}
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return &PostError{&alerts.StatusError{Code: resp.StatusCode}}
	}
	var a otlpAnswer
	if json.Unmarshal(answer, &a) == nil && len(a.PartialSuccess.RejectedLogRecords) > 0 &&
		strings.Trim(string(a.PartialSuccess.RejectedLogRecords), `"`) != "0" && s.Log != nil {
		s.Log.Warn("an OpenTelemetry receiver refused some events", "company", t.company, "receiver", t.id,
			"refused", strings.Trim(string(a.PartialSuccess.RejectedLogRecords), `"`), "why", a.PartialSuccess.ErrorMessage)
	}
	return nil
}

// tlsConfig is the TLS of a receiver with its own CA or client certificate: serverName the host it checks ("" for
// the one dialed, as HTTP's client sets it).
func tlsConfig(t target, serverName string) (*tls.Config, error) {
	cfg := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	if t.ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(t.ca)) {
			return nil, errors.New("the receiver's CA isn't one")
		}
		cfg.RootCAs = pool
	}
	if t.cert != "" {
		c, err := tls.X509KeyPair([]byte(t.cert), []byte(t.key))
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{c}
	}
	return cfg, nil
}
