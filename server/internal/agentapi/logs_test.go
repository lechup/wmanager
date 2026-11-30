package agentapi

import (
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"

	"github.com/lechup/wmanager/server/internal/computers"
)

// A batch as the server passes it on: the computer's labels the server's, the batch's own dropped; what Loki would
// never take, or what would cost the server far more than its size, refused.
func TestCheckBatch(t *testing.T) {
	c := computers.Computer{ID: "c0ffee", Company: "0c000000-0000-4000-8000-000000000001", Name: "OFFICE-03"}
	stream := func(labels, values string) string {
		return `{"streams":[{"stream":{` + labels + `},"values":[` + values + `]}]}`
	}
	out, err := checkBatch([]byte(stream(`"host":"x","computer":"y","job":"update","task":"T","extra":"z"`, `["1764460800000000000","hello"]`)), c)
	if err != nil {
		t.Fatal(err)
	}
	var b logBatch
	if err := json.Unmarshal(out, &b); err != nil {
		t.Fatal(err)
	}
	if l := b.Streams[0].Stream; len(l) != 5 || l["host"] != "office-03" || l["computer"] != "c0ffee" || l["job"] != "update" ||
		l["task"] != "T" || l["service_name"] != "wmanager" {
		t.Fatalf("the labels: %v", l)
	}
	many := strings.Repeat(`["1","x"],`, MaxLogLines) + `["1","x"]`
	for name, raw := range map[string]string{
		"no streams":         `{"streams":[]}`,
		"not JSON":           `{"streams":[`,
		"a label of lines":   stream(`"job":"a\nb"`, `["1","x"]`),
		"a long label":       stream(`"job":"`+strings.Repeat("j", 201)+`"`, `["1","x"]`),
		"a time not a time":  stream(`"job":"a"`, `["12a","x"]`),
		"a time too large":   stream(`"job":"a"`, `["99999999999999999999","x"]`),
		"a time of zero":     stream(`"job":"a"`, `["0","x"]`),
		"a signed time":      stream(`"job":"a"`, `["+1","x"]`),
		"a line too long":    stream(`"job":"a"`, `["1","`+strings.Repeat("l", MaxLogLine+1)+`"]`),
		"too many lines":     stream(`"job":"a"`, many),
		"many empty streams": `{"streams":[` + strings.Repeat(`{},`, 300_000) + `{}]}`,
		"many nulls":         stream(`"job":"a"`, strings.Repeat(`null,`, 300_000)+`null`),
		"three in a value":   stream(`"job":"a"`, `["1","x","y"]`),
		"many labels": stream(func() string {
			var l []string
			for i := range 11 {
				l = append(l, fmt.Sprintf(`"l%d":"v"`, i))
			}
			return strings.Join(l, ",")
		}(), `["1","x"]`),
	} {
		if _, err := checkBatch([]byte(raw), c); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
