package verify

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The actions approved in advance (requirement 18, docs/architecture.md "Actions approved in advance"): the state
// lists them, signed once with it; the panel starts one on a computer without a key, and the computer runs it only
// when the action is in its verified state, the computer is in one of its groups, the parameters fit their bounds
// (a number within them, or one of a fixed list: never free text) and its runs in the last hour are fewer than its
// limit.

// Action is an action approved in advance, as the state lists it.
type Action struct {
	Name    string        `json:"name"`     // e.g. "restart": the library item it comes from
	Script  string        `json:"script"`   // its script's path among the state's files (actions/<name>.ps1); "" the agent's own (WakeAction)
	Groups  []string      `json:"groups"`   // the groups whose computers may run it
	RunAs   string        `json:"run_as"`   // "system" or "user"
	Params  []ActionParam `json:"params"`   // its parameters, each given whenever it runs
	PerHour int           `json:"per_hour"` // the runs of it a computer takes in an hour
	Limit   int64         `json:"limit"`    // the seconds it may run
	// Targets are the groups whose computers its computer's parameter may name (WakeAction's only; v1.4,
	// NetworksLevel)
	Targets []string `json:"targets,omitzero"`
}

// ActionParam is a parameter of an action: a whole number within Min and Max, or one of Choices, or (Kind
// ParamComputer, v1.4) a computer of the state in the action's targets.
type ActionParam struct {
	Name    string   `json:"name"`
	Min     *int64   `json:"min,omitempty"`
	Max     *int64   `json:"max,omitempty"`
	Choices []string `json:"choices,omitempty"`
	Kind    string   `json:"kind,omitzero"`
}

// The bounds of the actions a state may list.
const (
	MaxActions      = 50
	maxActionParams = 10
	maxChoices      = 20
	maxParamNumber  = 1_000_000_000
)

var (
	actionName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	paramName  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	choiceText = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$`)
)

// CheckActions checks a state's actions, as ParseState does (for the panel and the library's tests).
func CheckActions(s *State) error { return checkActions(s) }

// checkActions checks the state's actions: each named once, its script among the state's files (none for the
// agent's own, WakeAction, which runs as SYSTEM, has targets and names one computer), its groups' names, who it runs
// as, its parameters' bounds, its runs an hour (1 to 60) and its time limit (a second to a day).
func checkActions(s *State) error {
	if len(s.Actions) > MaxActions {
		return bad("state: more than %d actions", MaxActions)
	}
	seen := map[string]bool{}
	for _, a := range s.Actions {
		if !actionName.MatchString(a.Name) || seen[a.Name] {
			return bad("state: an action's name %q bad or twice", a.Name)
		}
		seen[a.Name] = true
		if a.Name == WakeAction {
			if a.Script != "" || a.RunAs != "system" {
				return bad("state: action %s is the agent's own: no script, run as system", a.Name)
			}
			if len(a.Targets) == 0 {
				return bad("state: action %s: no target group", a.Name)
			}
			if err := checkNames("state: action "+a.Name+": targets", a.Targets, 100); err != nil {
				return err
			}
			if len(a.Params) != 1 || a.Params[0].Name != ParamComputer || a.Params[0].Kind != ParamComputer {
				return bad("state: action %s: one parameter, the computer", a.Name)
			}
		} else {
			if a.Script != "actions/"+a.Name+".ps1" { // its own file: not another group's, which would reach its computers
				return bad("state: action %s: its script is actions/%s.ps1, not %q", a.Name, a.Name, a.Script)
			}
			if _, ok := s.Files[a.Script]; !ok {
				return bad("state: action %s: its script %q isn't among the files", a.Name, a.Script)
			}
			if a.Targets != nil {
				return bad("state: action %s: only %s has targets", a.Name, WakeAction)
			}
		}
		if len(a.Groups) == 0 {
			return bad("state: action %s: no group", a.Name)
		}
		if err := checkNames("state: action "+a.Name+": groups", a.Groups, 100); err != nil {
			return err
		}
		if a.RunAs != "system" && a.RunAs != "user" {
			return bad("state: action %s: run as system or user", a.Name)
		}
		if a.PerHour < 1 || a.PerHour > 60 {
			return bad("state: action %s: 1 to 60 runs an hour", a.Name)
		}
		if a.Limit < 1 || a.Limit > 86400 {
			return bad("state: action %s: a time limit of 1 second to a day", a.Name)
		}
		if len(a.Params) > maxActionParams {
			return bad("state: action %s: more than %d parameters", a.Name, maxActionParams)
		}
		names := map[string]bool{}
		for _, p := range a.Params {
			if !paramName.MatchString(p.Name) || names[p.Name] {
				return bad("state: action %s: a parameter's name %q bad or twice", a.Name, p.Name)
			}
			names[p.Name] = true
			number := p.Min != nil || p.Max != nil
			if p.Kind == ParamComputer {
				if a.Name != WakeAction || number || p.Choices != nil {
					return bad("state: action %s: parameter %s: a computer only %s's, without bounds", a.Name, p.Name, WakeAction)
				}
				continue
			}
			if p.Kind != "" {
				return bad("state: action %s: parameter %s: no kind %q", a.Name, p.Name, clip(p.Kind))
			}
			switch {
			case number && len(p.Choices) > 0, !number && len(p.Choices) == 0:
				return bad("state: action %s: parameter %s is a number within bounds or one of a list", a.Name, p.Name)
			case number:
				if p.Min == nil || p.Max == nil || *p.Min > *p.Max || *p.Min < -maxParamNumber || *p.Max > maxParamNumber {
					return bad("state: action %s: parameter %s's bounds", a.Name, p.Name)
				}
			default:
				if len(p.Choices) > maxChoices {
					return bad("state: action %s: parameter %s: more than %d choices", a.Name, p.Name, maxChoices)
				}
				for i, c := range p.Choices {
					if !choiceText.MatchString(c) || slices.Contains(p.Choices[:i], c) {
						return bad("state: action %s: parameter %s: a choice %q bad or twice", a.Name, p.Name, c)
					}
				}
			}
		}
	}
	return nil
}

// Action is the state's action of the name, nil for none.
func (s *State) Action(name string) *Action {
	for i := range s.Actions {
		if s.Actions[i].Name == name {
			return &s.Actions[i]
		}
	}
	return nil
}

// MayRun says whether a computer of the groups may run the action: it is in one of the action's groups.
func (a *Action) MayRun(groups []string) bool {
	return slices.ContainsFunc(a.Groups, func(g string) bool {
		return slices.ContainsFunc(groups, func(h string) bool { return strings.EqualFold(g, h) })
	})
}

// CheckParams checks the parameters a run of the action is asked with: each of its parameters given once, nothing
// else, a number within its bounds (written plainly) or one of its choices, a computer's id (whether the state has it
// in the action's targets is State.MayTarget's).
func (a *Action) CheckParams(given map[string]string) error {
	if len(given) != len(a.Params) {
		return fmt.Errorf("action %s takes %d parameters, not %d", a.Name, len(a.Params), len(given))
	}
	for _, p := range a.Params {
		v, ok := given[p.Name]
		if !ok {
			return fmt.Errorf("action %s: parameter %s not given", a.Name, p.Name)
		}
		if p.Kind == ParamComputer {
			if len(v) != 64 || strings.Trim(v, "0123456789abcdef") != "" {
				return fmt.Errorf("action %s: parameter %s is a computer's id", a.Name, p.Name)
			}
			continue
		}
		if p.Min != nil {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || strconv.FormatInt(n, 10) != v || n < *p.Min || n > *p.Max {
				return fmt.Errorf("action %s: parameter %s is a number from %d to %d", a.Name, p.Name, *p.Min, *p.Max)
			}
			continue
		}
		if !slices.Contains(p.Choices, v) {
			return fmt.Errorf("action %s: parameter %s is one of %s", a.Name, p.Name, strings.Join(p.Choices, ", "))
		}
	}
	return nil
}
