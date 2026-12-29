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

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/safehttp"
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
// that name a tenant, an organization or a method to a proxy or a store in front (Loki's X-Scope-OrgID: the server's own
// Loki, reached as a private target, would take another company's tenant). Content-*, Proxy-* and X-Forwarded-* are
// refused whole; a name is compared in lower case, its underscores as dashes (as some proxies take them).
var refusedHeaders = []string{"host", "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade", "expect",
	"user-agent", "via", "forwarded", "x-real-ip", "x-scope-orgid", "x-grafana-org-id", "x-http-method-override",
	"x-http-method", "x-method-override"}

// refusedHeader is whether a header's name is one an administrator doesn't set.
func refusedHeader(name string) bool {
	n := strings.ReplaceAll(strings.ToLower(name), "_", "-")
	return slices.Contains(refusedHeaders, n) || strings.HasPrefix(n, "content-") || strings.HasPrefix(n, "proxy-") ||
		strings.HasPrefix(n, "x-forwarded-")
}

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
			refusedHeader(h.Name) || h.Value == "" || len(h.Value) > 4096 || strings.ContainsFunc(h.Value, func(r rune) bool { return r != ' ' && (r < 33 || r > 126) }) {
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

// checkOTLP checks an OpenTelemetry receiver's address: an https:// one as the webhooks' are, /v1/logs added to its
// path unless it ends so, as OTEL_EXPORTER_OTLP_ENDPOINT takes a base (Grafana Cloud's /otlp, Loki's /otlp/v1/logs).
func checkOTLP(address string) (string, error) {
	address, err := alerts.CheckWebhook(address)
	if err != nil {
		return "", &BadError{"url"}
	}
	u, err := url.Parse(address)
	if err != nil {
		return "", &BadError{"url"}
	}
	if !strings.HasSuffix(u.Path, "/v1/logs") {
		u.Path = strings.TrimSuffix(u.Path, "/") + "/v1/logs"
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

// anyOf is a JSON value as OTLP's AnyValue, read from its text: an object a key-value list (its keys in order, its
// null members left out), an array an array (a null in it an empty value), an integer of int64 an int, another number a
// double (one out of a double's range, or an integer past int64's, its text as a string), anything unreadable its
// text as a string.
func anyOf(raw jsontext.Value) otlpValue {
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	v, _, err := readAny(d)
	if err != nil {
		return str(string(raw))
	}
	return v
}

// readAny reads a JSON value as OTLP's AnyValue, and whether it was null.
func readAny(d *jsontext.Decoder) (otlpValue, bool, error) {
	tok, err := d.ReadToken()
	if err != nil {
		return otlpValue{}, false, err
	}
	switch tok.Kind() {
	case 'n':
		return otlpValue{}, true, nil
	case 't', 'f':
		b := tok.Bool()
		return otlpValue{BoolValue: &b}, false, nil
	case '"':
		return str(tok.String()), false, nil
	case '0':
		return number(tok.String()), false, nil
	case '[':
		a := &otlpArray{Values: []otlpValue{}}
		for d.PeekKind() != ']' {
			v, _, err := readAny(d)
			if err != nil {
				return otlpValue{}, false, err
			}
			a.Values = append(a.Values, v)
		}
		_, err := d.ReadToken()
		return otlpValue{ArrayValue: a}, false, err
	case '{':
		l := &otlpKVList{Values: []otlpKV{}}
		for d.PeekKind() != '}' {
			k, err := d.ReadToken()
			if err != nil {
				return otlpValue{}, false, err
			}
			key := k.String() // before the next read, which ends the token's life
			v, null, err := readAny(d)
			if err != nil {
				return otlpValue{}, false, err
			}
			if !null {
				l.Values = append(l.Values, otlpKV{key, v})
			}
		}
		_, err := d.ReadToken()
		return otlpValue{KvlistValue: l}, false, err
	}
	return otlpValue{}, false, errors.New("receivers: not a JSON value")
}

// number is a JSON number's text as OTLP's value.
func number(text string) otlpValue {
	if !strings.ContainsAny(text, ".eE") {
		if n, err := strconv.ParseInt(text, 10, 64); err == nil {
			return integer(n)
		}
		return str(text)
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsInf(f, 0) {
		return str(text)
	}
	return otlpValue{DoubleValue: &f}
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

// otlpRecord is an event's record: its time, severity, its data as the body, and its type, kind and number as
// attributes.
func otlpRecord(e Event, now time.Time) otlpLog {
	data := map[string]any{}
	if len(e.Data) > 0 {
		_ = json.Unmarshal(e.Data, &data) // for the severity only: the body is read from the text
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
	body := otlpValue{KvlistValue: &otlpKVList{Values: []otlpKV{}}}
	if len(e.Data) > 0 {
		body = anyOf(e.Data)
	}
	return otlpLog{TimeUnixNano: strconv.FormatInt(e.At.UnixNano(), 10), ObservedTimeUnixNano: strconv.FormatInt(now.UnixNano(), 10),
		SeverityNumber: n, SeverityText: text, Body: body, Attributes: attrs}
}

// otlpSize is about the size of an event's record in a request (MaxBody counts it): OTLP's JSON is a few times its data's.
func otlpSize(e Event) int {
	b, err := json.Marshal(otlpRecord(e, time.Time{}))
	if err != nil {
		return len(e.Data)*8 + 400
	}
	return len(b) + 40
}

// otlpBody is the request of events of the company's: a resource (the server and the company), a scope (wmanager), a
// record each.
func otlpBody(evs []Event, c Company, host string, now time.Time) ([]byte, error) {
	res := []otlpKV{{"service.name", str("wmanager-server")}, {"wmanager.company.id", str(c.ID)}, {"wmanager.company.name", str(c.Name)}}
	if host != "" {
		res = append(res, otlpKV{"host.name", str(host)})
	}
	recs := make([]otlpLog, 0, len(evs))
	for _, e := range evs {
		recs = append(recs, otlpRecord(e, now))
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
		return &PostError{safehttp.NoAddress(err)}
	}
	for _, h := range hs {
		req.Header.Set(h.Name, h.Value)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "wmanager-server")
	resp, err := client.Do(req)
	if err != nil {
		return &PostError{certRefused(safehttp.NoAddress(err))} // (a token in its path or query, of some)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusBadRequest {
		// OTLP says a request answered 400 isn't sent again: the records it refused are passed over (Loki keeps the others)
		return &PostError{&Passed{&alerts.StatusError{Code: resp.StatusCode}}}
	}
	if resp.StatusCode/100 != 2 {
		return &PostError{&alerts.StatusError{Code: resp.StatusCode}}
	}
	var a otlpAnswer
	if json.Unmarshal(answer, &a) == nil && s.Log != nil {
		n := strings.Trim(string(a.PartialSuccess.RejectedLogRecords), `"`)
		if n != "" && n != "0" && n != "null" {
			s.Log.Warn("an OpenTelemetry receiver refused some events", "company", t.company, "receiver", t.id, "refused", n,
				"why", a.PartialSuccess.ErrorMessage)
		} else if a.PartialSuccess.ErrorMessage != "" {
			s.Log.Warn("an OpenTelemetry receiver's warning", "company", t.company, "receiver", t.id, "why", a.PartialSuccess.ErrorMessage)
		}
	}
	return nil
}

// Passed is a receiver's refusal of events it won't take if given again (OTLP's 400): they are passed over, the
// refusal shown as the receiver's error.
type Passed struct{ Err error }

func (e *Passed) Error() string { return e.Err.Error() }
func (e *Passed) Unwrap() error { return e.Err }

// SetHeaders replaces an OpenTelemetry receiver's headers, for one of the company's administrators (a key changed:
// the receiver goes on from its last event). In the company's audit log (receiver.headers, their names only).
func SetHeaders(ctx context.Context, s *store.Store, accountID, companyID, id string, hs []Header) error {
	if err := checkHeaders(hs); err != nil {
		return err
	}
	if hs == nil {
		hs = []Header{}
	}
	b, err := json.Marshal(hs)
	if err != nil {
		return err
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var name string
		err := tx.QueryRow(ctx, `UPDATE receivers SET headers = $3 WHERE company_id = $1 AND id::text = $2 AND kind = 'otlp' RETURNING name`,
			companyID, id, string(b)).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNone
		} else if err != nil {
			return err
		}
		names := []string{}
		for _, h := range hs {
			names = append(names, h.Name)
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "receiver.headers",
			map[string]any{"receiver": id, "name": name, "headers": names})
		return err
	})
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
