package verify

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Library jobs with values (v1.3, requirement 31a; docs/v1.3.md "31 An employee joining and leaving"): a `once` item
// of the release whose script names, in lines of its head, each value it takes with a rule, and the longest life of
// its job:
//
//	# wmanager-job-value: account ^[A-Za-z0-9._-]{1,20}$
//	# wmanager-job-life: 2h
//
// A job of such an item holds the item and the values. The rules are read from the script, fetched by the job's hash,
// and the values and the life checked on the computer, in the server and in wmanager-sign (CheckJobScript): a value
// from the panel, a CSV or an API token reaches the script only as an environment variable (WMANAGER_PARAM_<NAME>,
// as the actions' parameters), never as code, and a hacked server can't stretch a job's life.

// JobValuesLevel is the state's level an agent takes jobs with an item or values at (an agent of v1.2 refuses them).
const JobValuesLevel = 4

// Limits of a job's values, and of the rules a script gives: a rule's program at most 1000 instructions, so reading
// a script's rules and checking its values costs little whoever wrote it (a hacked server's draft, a company's
// administrator's job on the shared server).
const (
	maxJobValues    = 32
	maxJobValue     = 1000 // bytes
	maxJobValueRule = 300
	maxJobRuleInsts = 1000
)

// jobValueName is a value's name: its variable WMANAGER_PARAM_<NAME> in upper case.
var jobValueName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// itemName is a library item's name.
var itemName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// checkJobValues checks a job's item and values as ParseJob reads them: values only with an item, run as SYSTEM, each
// name a variable's, each value one line of printable UTF-8 without space around it (a rule of its script says more).
func checkJobValues(j *Job) error {
	if j.Item != "" && !itemName.MatchString(j.Item) {
		return bad("job: item %q", j.Item)
	}
	if j.Item != "" && j.RunAs != "system" {
		return bad("job: a library item's job runs as SYSTEM")
	}
	if len(j.Values) > 0 && j.Item == "" {
		return bad("job: values without an item")
	}
	if len(j.Values) > maxJobValues {
		return bad("job: more than %d values", maxJobValues)
	}
	for k, v := range j.Values {
		if !jobValueName.MatchString(k) {
			return bad("job: a value's name %q", k)
		}
		if len(v) > maxJobValue || !utf8.ValidString(v) || strings.TrimSpace(v) != v || hidden(v) {
			return bad("job: value %s isn't one line of printable text of %d bytes at most, without space around it", k, maxJobValue)
		}
	}
	return nil
}

// hidden says whether a text has a control, formatting, separator of lines or invisible character (checkName's).
func hidden(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs) || invisible[r] {
			return true
		}
	}
	return false
}

// JobRule is a value a script takes: its name and its rule (the whole value must match it).
type JobRule struct {
	Name string
	Rule string // as the script gives it
	re   *regexp.Regexp
}

// JobRules are what a script's head declares: its values' rules, in its order, and its job's longest life (0: none).
type JobRules struct {
	Values []JobRule
	Life   time.Duration
}

// jobLine is a job line: its keyword regardless of case, then what it gives.
var jobLine = regexp.MustCompile(`(?i)^[ \t]*#[ \t]*(wmanager-job-value|wmanager-job-life)[ \t]*:(.*)$`)

// ParseJobRules reads a script's rules from its head: the lines before its first that is neither a comment nor
// blank (a BOM before it, lines ended by CRLF or LF). A job line anywhere after the head, a line of the head with a
// lone CR, more than 32 values, a value named twice, a rule longer than 300 bytes, one that isn't a whole RE2
// expression of its own (matched against the whole value; Go's syntax, Perl's flags) or whose program is larger
// than 1000 instructions, a life not a positive duration of 7 days at most, or two lives, are refused. Nothing is
// compiled before the lines are counted.
func ParseJobRules(script []byte) (JobRules, error) {
	text := strings.TrimPrefix(string(script), "\uFEFF")
	type line struct{ kind, rest string }
	var lines []line
	head := true
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSuffix(l, "\r")
		t := strings.TrimSpace(l)
		if head && t != "" && !strings.HasPrefix(t, "#") {
			head = false
		}
		m := jobLine.FindStringSubmatch(l)
		switch {
		case m == nil:
			if head && strings.Contains(l, "\r") {
				return JobRules{}, bad("job: a line of the script's head with a lone CR")
			}
			continue
		case !head:
			return JobRules{}, bad("job: a job line after the script's head: %q", strings.TrimSpace(l))
		case strings.Contains(l, "\r"):
			return JobRules{}, bad("job: a job line with a lone CR")
		}
		lines = append(lines, line{strings.ToLower(m[1]), strings.TrimSpace(m[2])})
		if len(lines) > maxJobValues+1 {
			return JobRules{}, bad("job: the script takes more than %d values", maxJobValues)
		}
	}
	var r JobRules
	lives := 0
	for _, l := range lines {
		if l.kind == "wmanager-job-life" {
			lives++
			d, err := time.ParseDuration(l.rest)
			if err != nil || d <= 0 || d > MaxJobLife || lives > 1 {
				return JobRules{}, bad("job: the script's life %q (one, a positive duration of %v at most)", l.rest, MaxJobLife)
			}
			r.Life = d
			continue
		}
		name, rule, _ := strings.Cut(l.rest, " ")
		rule = strings.TrimSpace(rule)
		if !jobValueName.MatchString(name) || rule == "" || len(rule) > maxJobValueRule {
			return JobRules{}, bad("job: the script's value line %q", l.rest)
		}
		if slices.ContainsFunc(r.Values, func(v JobRule) bool { return v.Name == name }) {
			return JobRules{}, bad("job: the script names value %s twice", name)
		}
		if len(r.Values) == maxJobValues {
			return JobRules{}, bad("job: the script takes more than %d values", maxJobValues)
		}
		re, err := compileRule(rule)
		if err != nil {
			return JobRules{}, bad("job: value %s's rule %q: %v", name, rule, err)
		}
		r.Values = append(r.Values, JobRule{Name: name, Rule: rule, re: re})
	}
	return r, nil
}

// compileRule compiles a rule matched against the whole value: an RE2 expression of its own (its groups closed in
// it, so nothing escapes the anchors), its program bounded, anchored by its syntax tree's own form.
func compileRule(rule string) (*regexp.Regexp, error) {
	tree, err := syntax.Parse(rule, syntax.Perl)
	if err != nil {
		return nil, err
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return nil, err
	}
	if len(prog.Inst) > maxJobRuleInsts {
		return nil, fmt.Errorf("a program of %d instructions, more than %d", len(prog.Inst), maxJobRuleInsts)
	}
	return regexp.Compile(`^(?:` + tree.String() + `)$`)
}

// Check checks a value against its rule.
func (r JobRule) Check(value string) error {
	if !r.re.MatchString(value) {
		return bad("job: value %s isn't as its script's rule says (%q)", r.Name, r.Rule)
	}
	return nil
}

// CheckJobScript checks a job against its script's rules (the script the job names, its hash checked by the
// caller): every value the script takes given and as its rule says, no other, and the job valid no longer after its
// signing than the script's life. A job of a script without rules has no values.
func CheckJobScript(j *Job, script []byte) error {
	if err := checkJobValues(j); err != nil {
		return err
	}
	r, err := ParseJobRules(script)
	if err != nil {
		return err
	}
	for _, v := range r.Values {
		got, ok := j.Values[v.Name]
		if !ok {
			return bad("job: no value %s, which its script takes", v.Name)
		}
		if err := v.Check(got); err != nil {
			return err
		}
	}
	for k := range j.Values {
		if !slices.ContainsFunc(r.Values, func(v JobRule) bool { return v.Name == k }) {
			return bad("job: value %s, which its script doesn't take", k)
		}
	}
	if r.Life > 0 && j.Expires.Sub(j.SignedAt) > r.Life {
		return bad("job: valid for %v after signing, its script allows %v", j.Expires.Sub(j.SignedAt).Round(time.Second), r.Life)
	}
	return nil
}
