package verify_test

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

const joinScript = "\uFEFF# wmanager library: employee-join, revision 1\r\n" +
	"# wmanager-job-value: account ^[A-Za-z0-9._-]{1,20}$\r\n" +
	"#  WMANAGER-JOB-VALUE : full_name [\\p{L} .'-]{1,100}\r\n" +
	"# wmanager-job-life: 2h\r\n" +
	"$ErrorActionPreference = 'Stop'\r\n"

func TestParseJobRules(t *testing.T) {
	r, err := verify.ParseJobRules([]byte(joinScript))
	if err != nil || len(r.Values) != 2 || r.Values[0].Name != "account" || r.Values[1].Name != "full_name" ||
		r.Values[1].Rule != `[\p{L} .'-]{1,100}` || r.Life != 2*time.Hour {
		t.Fatalf("the rules: %+v %v", r, err)
	}
	if r, err := verify.ParseJobRules([]byte("Write-Output 1\n")); err != nil || len(r.Values) != 0 || r.Life != 0 {
		t.Fatalf("no rules: %+v %v", r, err)
	}
	for name, script := range map[string]string{
		"a name in capitals": "# wmanager-job-value: Account ^a$\n",
		"no rule":            "# wmanager-job-value: account\n",
		"a value twice":      "# wmanager-job-value: a ^a$\n# wmanager-job-value: a ^b$\n",
		"a rule not RE2":     "# wmanager-job-value: a (?=x)\n",
		"a long rule":        "# wmanager-job-value: a " + strings.Repeat("a", 301) + "\n",
		"two lives":          "# wmanager-job-life: 1h\n# wmanager-job-life: 2h\n",
		"a life of 8 days":   "# wmanager-job-life: 192h\n",
		"a life not time":    "# wmanager-job-life: soon\n",
		"no life":            "# wmanager-job-life: 0s\n",
		// A rule whose groups don't close in it would escape the anchors: ^(?:[a-z]{1,20})|(.*)$
		"a rule's groups not closed": "# wmanager-job-value: a [a-z]{1,20})|(.*\n",
		"a large program":            "# wmanager-job-value: a .{1,1000}\n",
		"33 values":                  strings.Repeat("# wmanager-job-value: a ^a$\n", 33),
		"a job line after the head":  "# wmanager library: x, revision 1\nWrite-Output 1\n# wmanager-job-life: 2h\n",
		"a lone CR":                  "# wmanager-job-value: a [a-z]+\r# wmanager-job-life: 2h\n",
	} {
		if _, err := verify.ParseJobRules([]byte(script)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestCheckJobScript(t *testing.T) {
	job := func() *verify.Job {
		return &verify.Job{SignedAt: now, Expires: now.Add(2 * time.Hour), Item: "employee-join", RunAs: "system",
			Values: map[string]string{"account": "jkowalski", "full_name": "Jan Kowalski-Żak"}}
	}
	if err := verify.CheckJobScript(job(), []byte(joinScript)); err != nil {
		t.Fatalf("a good job: %v", err)
	}
	for name, mod := range map[string]func(*verify.Job){
		"no value":              func(j *verify.Job) { delete(j.Values, "full_name") },
		"another value":         func(j *verify.Job) { j.Values["shell"] = "x" },
		"against its rule":      func(j *verify.Job) { j.Values["account"] = "j kowalski" },
		"the rule's whole":      func(j *verify.Job) { j.Values["account"] = "jkowalski;rm" }, // the rule matches the whole value
		"empty":                 func(j *verify.Job) { j.Values["account"] = "" },
		"longer than its life":  func(j *verify.Job) { j.Expires = now.Add(2*time.Hour + time.Second) },
		"an alternation's half": func(j *verify.Job) { j.Values["full_name"] = "Jan|x" },
	} {
		j := job()
		mod(j)
		if err := verify.CheckJobScript(j, []byte(joinScript)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// \Q quotes to the rule's end: a literal, anchored still
	quoted := []byte("# wmanager-job-value: a \\Qx)|(.*\n")
	if err := verify.CheckJobScript(&verify.Job{Item: "x", RunAs: "system", Values: map[string]string{"a": "x)|(.*"}}, quoted); err != nil {
		t.Errorf("a quoted rule: %v", err)
	}
	if err := verify.CheckJobScript(&verify.Job{Item: "x", RunAs: "system", Values: map[string]string{"a": "x"}}, quoted); err == nil {
		t.Error("a quoted rule matched in part")
	}
	// The cost is bounded before anything compiles: thousands of heavy lines refused at once
	heavy := strings.Repeat("# wmanager-job-value: a (.{1,1000}){1,9}\n", 5000)
	start := time.Now()
	if _, err := verify.ParseJobRules([]byte(heavy)); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("heavy rules: %v in %v", err, time.Since(start))
	}
	// A rule with an alternation is matched whole too
	alt := []byte("# wmanager-job-value: kind a|b\n")
	if err := verify.CheckJobScript(&verify.Job{Item: "x", RunAs: "system", Values: map[string]string{"kind": "ab"}}, alt); err == nil {
		t.Error("an alternation matched in part")
	}
	if err := verify.CheckJobScript(&verify.Job{Item: "x", RunAs: "system", Values: map[string]string{"kind": "b"}}, alt); err != nil {
		t.Errorf("an alternation: %v", err)
	}
	// A script without rules: a job without values only
	if err := verify.CheckJobScript(&verify.Job{SignedAt: now, Expires: now.Add(7 * 24 * time.Hour)}, []byte("Write-Output 1")); err != nil {
		t.Errorf("a plain job: %v", err)
	}
	if err := verify.CheckJobScript(job(), []byte("Write-Output 1")); err == nil {
		t.Error("values to a script without rules")
	}
}

func TestJobItemValues(t *testing.T) {
	c := newCompany(t)
	ch, err := verify.VerifyChain(c.fingerprint(), c.lists)
	if err != nil {
		t.Fatal(err)
	}
	job := func() verify.Job {
		return verify.Job{Format: 1, Type: "job", SignedAt: now, Company: c.id(), ID: nonce(),
			Computers: []string{strings.Repeat("cd", 32)}, Script: strings.Repeat("ef", 32), RunAs: "system",
			StartAfter: now, Expires: now.Add(2 * time.Hour), Limit: 600}
	}
	// A plain job has neither member (an agent of v1.2 reads it)
	raw := marshal(t, job())
	if strings.Contains(string(raw), `"item"`) || strings.Contains(string(raw), `"values"`) {
		t.Fatalf("a plain job: %s", raw)
	}
	j := job()
	j.Item, j.Values = "employee-join", map[string]string{"account": "jkowalski", "full_name": "Jan Kowalski"}
	got, err := ch.VerifyJob(sign(t, c.anna, marshal(t, j)), ch.AdminKeys())
	if err != nil || got.Item != "employee-join" || got.Values["full_name"] != "Jan Kowalski" {
		t.Fatalf("a job with values: %+v %v", got, err)
	}
	for name, mod := range map[string]func(*verify.Job){
		"values without an item":  func(j *verify.Job) { j.Values = map[string]string{"a": "b"} },
		"an item's bad name":      func(j *verify.Job) { j.Item = "../x" },
		"a value's bad name":      func(j *verify.Job) { j.Item, j.Values = "x", map[string]string{"A": "b"} },
		"a value of two lines":    func(j *verify.Job) { j.Item, j.Values = "x", map[string]string{"a": "b\nc"} },
		"a long value":            func(j *verify.Job) { j.Item, j.Values = "x", map[string]string{"a": strings.Repeat("b", 1001)} },
		"a line separator":        func(j *verify.Job) { j.Item, j.Values = "x", map[string]string{"a": "b\u2028c"} },
		"a bidi override":         func(j *verify.Job) { j.Item, j.Values = "x", map[string]string{"a": "b\u202ec"} },
		"a zero-width space":      func(j *verify.Job) { j.Item, j.Values = "x", map[string]string{"a": "b\u200bc"} },
		"space around a value":    func(j *verify.Job) { j.Item, j.Values = "x", map[string]string{"a": " b"} },
		"an item run as the user": func(j *verify.Job) { j.Item, j.RunAs = "x", "user" },
	} {
		j := job()
		mod(&j)
		if _, err := ch.VerifyJob(sign(t, c.anna, marshal(t, j)), ch.AdminKeys()); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// A null member is refused
	var obj map[string]any
	if err := json.Unmarshal(marshal(t, job()), &obj); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{"values null": map[string]any{"values": nil}, "values empty": map[string]any{"values": map[string]any{}},
		"an item empty": map[string]any{"item": ""}, "an item empty with values empty": map[string]any{"item": "", "values": map[string]any{}}} {
		o := map[string]any{}
		for k, x := range obj {
			o[k] = x
		}
		for k, x := range v.(map[string]any) {
			o[k] = x
		}
		raw, _ := json.Marshal(o)
		if _, err := ch.VerifyJob(sign(t, c.anna, raw), ch.AdminKeys()); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
