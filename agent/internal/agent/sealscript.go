package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/seal"
	"github.com/lechup/wmanager/verify"
)

// Sealing for scripts (v1.5, part 45a-4; decided 2027-01-02, docs/agent.md "The sealing keys"): `wmanager-agent seal`
// and `open`, which a script run as SYSTEM runs, seal a secret to computers of the state and open one sealed to this
// computer, for a purpose of scripts alone (ScriptPurpose): a script can't open what the agent seals for itself (a
// TOTP secret), nor seal for the agent's own purposes, so it can't plant on other computers what the agent would take
// as its own. (A script meaning harm, as SYSTEM, could use the key itself: the administrators' signature on each
// script is what keeps it from the agent's own secrets.) Sealer and receivers are computers the state applied lists,
// verified as the payload's view of it (verifiedState): a hacked server can name none of its own.

// ScriptPrefix is what each purpose of scripts begins with.
const ScriptPrefix = "script:"

var scriptName = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,56}$`)

// ErrScriptName is a name of scripts' secrets that isn't one.
var ErrScriptName = errors.New(
	"not a name of scripts' secrets: a lower-case letter, then up to 56 of a-z, 0-9, '.' and '-'")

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
func (a *Agent) SealForScripts(ctx context.Context, managed, name, job string, to []string,
	secret []byte) ([]seal.Sealed, []Unsealed, error) {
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
			unsealed = append(unsealed, Unsealed{c,
				"the server passes on no sealing key of it that checks (offline for 7 days, or no agent of v1.5)"})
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
func (a *Agent) OpenForScripts(managed, name, job string, s seal.Sealed,
	decrypt func([]byte) ([]byte, error)) ([]byte, error) {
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

// MaxSealedIn is the largest sealed blob `open` reads: a secret of seal.MaxSecret in base64, with the rest.
const MaxSealedIn = 256 << 10

var scriptJob = regexp.MustCompile(seal.JobForm)

// SealUsage checks the words of `seal <name> <job> <computer id>...` and `open <name> <job>`.
func SealUsage(cmd string, args []string) error {
	switch {
	case cmd == "seal" && len(args) < 3:
		return errors.New("seal <name> <job> <computer id>...: the secret on stdin")
	case cmd == "open" && len(args) != 2:
		return errors.New("open <name> <job>: the sealed secret on stdin")
	case cmd != "seal" && cmd != "open":
		return fmt.Errorf("no command %.20q", cmd)
	}
	if _, err := ScriptPurpose(args[0]); err != nil {
		return err
	}
	if !scriptJob.MatchString(args[1]) {
		return fmt.Errorf("not a job's label (%s): %.140q", seal.JobForm, args[1])
	}
	return nil
}

// SealCommand runs `wmanager-agent seal` or `open` as a script run as SYSTEM runs it (the caller checked that, and
// loaded the agent): the secret, or the sealed blob, read from in; what it gives written to out (the sealed blobs
// and the computers left out, as JSON; the secret, its bytes as they were sealed); its errors to errw. openKey opens
// the computer's sealing key, for open. Its exit code: 0 done, 1 refused or failed, 2 usage, 3 sealed to some of
// the computers only (those left out in the output's unsealed, and on errw).
func (a *Agent) SealCommand(ctx context.Context, managed, cmd string, args []string, in io.Reader, out, errw io.Writer,
	openKey func() (decrypt func([]byte) ([]byte, error), closeKey func(), err error)) int {
	fail := func(code int, err error) int {
		fmt.Fprintf(errw, "wmanager-agent %s: %v\n", cmd, err)
		return code
	}
	if err := SealUsage(cmd, args); err != nil {
		return fail(2, err)
	}
	limit := int64(seal.MaxSecret)
	if cmd == "open" {
		limit = MaxSealedIn
	}
	b, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil {
		return fail(1, err)
	}
	if int64(len(b)) > limit {
		return fail(1, fmt.Errorf("more than %d bytes on stdin", limit))
	}
	if cmd == "open" {
		var s seal.Sealed
		if err := json.Unmarshal(b, &s, json.RejectUnknownMembers(true)); err != nil {
			return fail(1, fmt.Errorf("not a sealed secret: %w", err))
		}
		decrypt, closeKey, err := openKey()
		if err != nil {
			return fail(1, err)
		}
		defer closeKey()
		secret, err := a.OpenForScripts(managed, args[0], args[1], s, decrypt)
		if err != nil {
			return fail(1, err)
		}
		if _, err := out.Write(secret); err != nil {
			return fail(1, err)
		}
		return 0
	}
	sealed, unsealed, err := a.SealForScripts(ctx, managed, args[0], args[1], args[2:], b)
	if err != nil {
		return fail(1, err)
	}
	j, err := json.Marshal(struct { // (none: [], as json/v2 writes a nil slice)
		Sealed   []seal.Sealed `json:"sealed"`
		Unsealed []Unsealed    `json:"unsealed"`
	}{sealed, unsealed}, json.Deterministic(true))
	if err != nil {
		return fail(1, err)
	}
	if _, err := out.Write(append(j, '\n')); err != nil {
		return fail(1, err)
	}
	for _, u := range unsealed {
		fmt.Fprintf(errw, "wmanager-agent seal: not sealed to %s: %s\n", u.Computer, u.Why)
	}
	if len(unsealed) > 0 {
		return 3
	}
	return 0
}
