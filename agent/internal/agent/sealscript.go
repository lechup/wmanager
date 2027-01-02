package agent

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/seal"
	"github.com/lechup/wmanager/verify"
)

// Sealing for scripts (v1.5, part 45a-4; decided 2027-01-02, docs/agent.md "The sealing keys"): `wmanager-agent seal`
// and `open`, which a script run as SYSTEM runs, seal a secret to computers of the state and open one sealed to this
// computer, for a purpose of scripts alone (ScriptPurpose): a script can't open what the agent seals for itself (a
// TOTP secret), nor seal for the agent's own purposes, so a group's script can't plant on other computers what the
// agent would take as its own. Sealer and receivers are computers the state applied lists, verified as the payload's
// view of it (verifiedState): a hacked server can name none of its own.

// ScriptPrefix is what each purpose of scripts begins with.
const ScriptPrefix = "script:"

var scriptName = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,56}$`)

// ErrScriptName is a name of scripts' secrets that isn't one.
var ErrScriptName = errors.New("not a name of scripts' secrets: a lower-case letter, then up to 56 of a-z, 0-9, '.' and '-'")

// ErrNotListed is a computer the state applied doesn't list: nothing is sealed to it, nor opened from it.
var ErrNotListed = errors.New("not a computer the state applied lists")

// ScriptPurpose is the purpose of the scripts' secrets of that name: "script:" and the name.
func ScriptPurpose(name string) (string, error) {
	if !scriptName.MatchString(name) {
		return "", fmt.Errorf("%w: %.70q", ErrScriptName, name)
	}
	return ScriptPrefix + name, nil
}

// Unsealed is a computer a secret wasn't sealed to, and why.
type Unsealed struct {
	Computer string `json:"computer"`
	Why      string `json:"why"`
}

// SealForScripts seals a secret for the scripts' secrets of the name and the job (a label both ends agree on) to the
// computers of those ids, each once: those the state applied (the copy in managed) lists, whose sealing key the server
// passes on and checks (receivers). The rest are unsealed, with why.
func (a *Agent) SealForScripts(ctx context.Context, managed, name, job string, to []string, secret []byte) ([]seal.Sealed, []Unsealed, error) {
	purpose, err := ScriptPurpose(name)
	if err != nil {
		return nil, nil, err
	}
	id, st, _, err := verifiedState(a.Dir, managed)
	if err != nil {
		return nil, nil, err
	}
	me, err := a.Client.SPKI()
	if err != nil {
		return nil, nil, err
	}
	if agentproto.ID(me) != id.Computer {
		return nil, nil, errors.New("the computer's key isn't the one it enrolled with")
	}
	listed := map[string]bool{}
	for _, c := range st.Computers {
		listed[c.ID] = true
	}
	var ask []string
	var unsealed []Unsealed
	for _, c := range to {
		switch {
		case slices.Contains(ask, c) || slices.ContainsFunc(unsealed, func(u Unsealed) bool { return u.Computer == c }):
		case !listed[c]:
			unsealed = append(unsealed, Unsealed{c, ErrNotListed.Error()})
		default:
			ask = append(ask, c)
		}
	}
	got, missing, err := a.receivers(ctx, ask)
	if err != nil {
		return nil, nil, err
	}
	var out []seal.Sealed
	for _, c := range ask {
		if slices.Contains(missing, c) {
			unsealed = append(unsealed, Unsealed{c, "the server passes on no sealing key of it that checks (offline for 7 days, or no agent of v1.5)"})
			continue
		}
		s, err := seal.Seal(got[c], me, a.Client.Key.SignDigest, purpose, job, secret)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, s)
	}
	return out, unsealed, nil
}

// OpenForScripts opens a secret sealed to this computer for the scripts' secrets of the name and the job, by a
// computer the state applied (the copy in managed) lists; decrypt is the sealing key's, in the TPM.
func (a *Agent) OpenForScripts(managed, name, job string, s seal.Sealed, decrypt func([]byte) ([]byte, error)) ([]byte, error) {
	purpose, err := ScriptPurpose(name)
	if err != nil {
		return nil, err
	}
	id, st, _, err := verifiedState(a.Dir, managed)
	if err != nil {
		return nil, err
	}
	listed := func(sealer string) bool {
		return slices.ContainsFunc(st.Computers, func(c verify.Computer) bool { return c.ID == sealer })
	}
	return seal.Open(s, id.Computer, purpose, job, listed, decrypt)
}
