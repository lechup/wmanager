package receivers

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"
	"testing"
	"time"
)

// An OpenTelemetry receiver's address takes /v1/logs unless its path ends so; its headers leave out those the server
// sets, in any case and with underscores.
func TestOTLPAddressAndHeaders(t *testing.T) {
	for in, want := range map[string]string{
		"https://otel.example.com":              "https://otel.example.com/v1/logs",
		"https://otel.example.com:4318/":        "https://otel.example.com:4318/v1/logs",
		"https://otlp-gateway.example.net/otlp": "https://otlp-gateway.example.net/otlp/v1/logs",
		"https://loki.example.com/otlp/v1/logs": "https://loki.example.com/otlp/v1/logs",
		"https://dt.example.com/api/v2/otlp/":   "https://dt.example.com/api/v2/otlp/v1/logs",
	} {
		if got, err := checkOTLP(in); err != nil || got != want {
			t.Errorf("%s: %s %v, want %s", in, got, err, want)
		}
	}
	for _, h := range []string{"Content-Range", "content-language", "X_Scope_OrgID", "X-Grafana-Org-Id", "X-Http-Method-Override", "Proxy-Foo",
		"X-Forwarded-For", "HOST"} {
		if checkHeaders([]Header{{h, "x"}}) == nil {
			t.Errorf("%s taken", h)
		}
	}
	if err := checkHeaders([]Header{{"Authorization", "Basic dXNlcjp0b2tlbg=="}, {"DD-API-KEY", "k"}}); err != nil {
		t.Fatal(err)
	}
}

// The data's numbers as OTLP's values, exactly: an int64 an int, a bigger integer or one past a double its text, a
// fraction a double; null members left out, a null in an array an empty value; data that isn't JSON its text.
func TestOTLPValues(t *testing.T) {
	for in, want := range map[string]string{
		`{"n":9007199254740993}`:               `{"kvlistValue":{"values":[{"key":"n","value":{"intValue":"9007199254740993"}}]}}`,
		`{"n":12345678901234567890}`:           `{"kvlistValue":{"values":[{"key":"n","value":{"stringValue":"12345678901234567890"}}]}}`,
		`{"a":1e400,"b":"x"}`:                  `{"kvlistValue":{"values":[{"key":"a","value":{"stringValue":"1e400"}},{"key":"b","value":{"stringValue":"x"}}]}}`,
		`{"d":1.5,"z":null,"l":[1,null,true]}`: `{"kvlistValue":{"values":[{"key":"d","value":{"doubleValue":1.5}},{"key":"l","value":{"arrayValue":{"values":[{"intValue":"1"},{},{"boolValue":true}]}}}]}}`,
		`["a",{"b":{}}]`:                       `{"arrayValue":{"values":[{"stringValue":"a"},{"kvlistValue":{"values":[{"key":"b","value":{"kvlistValue":{"values":[]}}}]}}]}}`,
		`{"s":"","f":false}`:                   `{"kvlistValue":{"values":[{"key":"s","value":{"stringValue":""}},{"key":"f","value":{"boolValue":false}}]}}`,
	} {
		b, err := json.Marshal(anyOf(jsontext.Value(in)))
		if err != nil || string(b) != want {
			t.Errorf("%s:\n%s\nwant\n%s", in, b, want)
		}
	}
	if b, _ := json.Marshal(anyOf(jsontext.Value(`{"a":`))); string(b) != `{"stringValue":"{\"a\":"}` {
		t.Errorf("not JSON: %s", b)
	}
	// A record's size, which MaxBody counts, is its OTLP's: a few times its data's
	e := Event{Seq: 1, At: time.Now(), Type: "security", Kind: "usb", Data: jsontext.Value(`{"fields":{"a":[1,2,3,4,5,6,7,8,9,10]},"log":"x"}`)}
	if n := otlpSize(e); n < 3*len(e.Data) {
		t.Errorf("a record's size %d for %d of data", n, len(e.Data))
	}
	b, _ := json.Marshal(otlpRecord(e, time.Now()))
	if !strings.Contains(string(b), `"severityNumber":13`) {
		t.Errorf("the record: %s", b)
	}
}
