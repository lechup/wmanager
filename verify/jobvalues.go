package verify

import (
	"regexp"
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

// Limits of a job's values.
const (
	maxJobValues    = 32
	maxJobValue     = 1000 // bytes
	maxJobValueRule = 300
)

// jobValueName is a value's name: its variable WMANAGER_PARAM_<NAME> in upper case.
var jobValueName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// itemName is a library item's name.
var itemName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// checkJobValues checks a job's item and values as ParseJob reads them: values only with an item, each name a
// variable's, each value one line of printable UTF-8 (a rule of its script says more).
func checkJobValues(j *Job) error {
	if j.Item != "" && !itemName.MatchString(j.Item) {
		return bad("job: item %q", j.Item)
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
		if len(v) > maxJobValue || !utf8.ValidString(v) || strings.ContainsFunc(v, unicode.IsControl) {
			return bad("job: value %s isn't one line of text of %d bytes at most", k, maxJobValue)
		}
	}
	return nil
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

var (
	jobValueLine = regexp.MustCompile(`(?im)^[ \t]*#[ \t]*wmanager-job-value[ \t]*:(.*)$`)
	jobLifeLine  = regexp.MustCompile(`(?im)^[ \t]*#[ \t]*wmanager-job-life[ \t]*:(.*)$`)
)

// ParseJobRules reads a script's rules: a value named twice, a rule that doesn't compile (Go's RE2, matched against
// the whole value) or is longer than 300 bytes, a life not a positive duration of 7 days at most, or two lives, are
// refused.
func ParseJobRules(script []byte) (JobRules, error) {
	text := strings.TrimPrefix(string(script), "\uFEFF")
	var r JobRules
	for _, m := range jobValueLine.FindAllStringSubmatch(text, -1) {
		name, rule, _ := strings.Cut(strings.TrimSpace(strings.TrimSuffix(m[1], "\r")), " ")
		rule = strings.TrimSpace(rule)
		if !jobValueName.MatchString(name) || rule == "" || len(rule) > maxJobValueRule {
			return JobRules{}, bad("job: the script's value line %q", strings.TrimSpace(m[0]))
		}
		if slices.ContainsFunc(r.Values, func(v JobRule) bool { return v.Name == name }) {
			return JobRules{}, bad("job: the script names value %s twice", name)
		}
		re, err := regexp.Compile(`^(?:` + rule + `)$`)
		if err != nil {
			return JobRules{}, bad("job: value %s's rule: %v", name, err)
		}
		r.Values = append(r.Values, JobRule{Name: name, Rule: rule, re: re})
	}
	if len(r.Values) > maxJobValues {
		return JobRules{}, bad("job: the script takes more than %d values", maxJobValues)
	}
	lives := jobLifeLine.FindAllStringSubmatch(text, -1)
	switch {
	case len(lives) > 1:
		return JobRules{}, bad("job: the script gives its life twice")
	case len(lives) == 1:
		d, err := time.ParseDuration(strings.TrimSpace(strings.TrimSuffix(lives[0][1], "\r")))
		if err != nil || d <= 0 || d > MaxJobLife {
			return JobRules{}, bad("job: the script's life %q", strings.TrimSpace(lives[0][1]))
		}
		r.Life = d
	}
	return r, nil
}

// Check checks a value against its rule.
func (r JobRule) Check(value string) error {
	if !r.re.MatchString(value) {
		return bad("job: value %s isn't as its script's rule says (%s)", r.Name, r.Rule)
	}
	return nil
}

// CheckJobScript checks a job against its script's rules (the script the job names, its hash checked by the
// caller): every value the script takes given and as its rule says, no other, and the job valid no longer after its
// signing than the script's life. A job of a script without rules has no values.
func CheckJobScript(j *Job, script []byte) error {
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
