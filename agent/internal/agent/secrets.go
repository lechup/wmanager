package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"unicode/utf8"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/verify"
)

// The secrets' values on the computer (stage 4b-3, docs/state.md): the agent fetches those its computer's scripts
// declare with the state it applies, checks each against the state's hash (a hacked server can read them, not
// change them), and keeps them in its folder, sealed for SYSTEM (DPAPI on Windows: Agent.Protect). The payload gets
// them from `wmanager-agent verify -secrets`, each script only those it declares.

// SecretsFile is the secrets' values kept, in the agent's folder.
const SecretsFile = "secrets.bin"

// heldSecrets is what SecretsFile keeps, sealed: the values for the state applied (its statement's hash), each with
// its salt, so that one a later state names unchanged is checked again and kept.
type heldSecrets struct {
	Hash    string                `json:"hash"`
	Secrets map[string]keptSecret `json:"secrets"`
}

type keptSecret struct {
	Salt  []byte `json:"salt"`
	Value []byte `json:"value"`
}

// secretsReport is what keepSecrets left out, for the log: names the state doesn't name (counted only: a hacked
// server could send any number), values that aren't the ones the state names, and values that aren't text.
type secretsReport struct {
	unknown          int
	refused, notText []string
}

// keepSecrets are the values for the state st (whose statement's hash is hash): those kept before for that same
// state (applied again: after a new admin list, before anyone signs one again, the server may give none for it),
// checked again; then each the server gives that checks against its hash, the first given of a name. A value of a
// secret is text (typed in wmanager-sign). Values kept for another state aren't carried: the computer's groups may
// have changed, and with them the secrets it may have.
func keepSecrets(st *verify.State, hash string, before *heldSecrets, given []client.Secret) (map[string]keptSecret, secretsReport) {
	keep := map[string]keptSecret{}
	var r secretsReport
	if before != nil && before.Hash == hash {
		for name, k := range before.Secrets {
			if want, ok := st.Secrets[name]; ok && verify.SecretHash(st.Company, name, k.Salt, k.Value) == want {
				keep[name] = k
			}
		}
	}
	seen := map[string]bool{}
	for _, s := range given {
		want, ok := st.Secrets[s.Name]
		switch {
		case !ok:
			r.unknown++
		case seen[s.Name]:
		case verify.SecretHash(st.Company, s.Name, s.Salt, s.Value) != want:
			r.refused = append(r.refused, s.Name)
		case !utf8.Valid(s.Value):
			r.notText = append(r.notText, s.Name)
		default:
			keep[s.Name] = keptSecret{Salt: s.Salt, Value: s.Value}
		}
		if ok {
			seen[s.Name] = true
		}
	}
	return keep, r
}

// sealSecrets are the values for the state st (whose statement's hash is hash), sealed, to keep once its copy is in
// place: fetched, unless the state names none. A value that doesn't check is left out and said once (the script that
// declares it doesn't run).
func (a *Agent) sealSecrets(ctx context.Context, st *verify.State, hash string) ([]byte, error) {
	var given []client.Secret
	if len(st.Secrets) > 0 {
		var err error
		given, err = a.Client.Secrets(ctx)
		if client.Status(err) == http.StatusNotFound {
			given, err = nil, nil // a server before secrets were given: none, as when it withholds them
		}
		if err != nil {
			return nil, fmt.Errorf("the secrets: %w", err)
		}
	}
	before, _ := readSecrets(a.Dir, a.Unprotect)
	keep, r := keepSecrets(st, hash, before, given)
	if r.unknown > 0 {
		a.Log.Warn("the server gave secrets the state doesn't name; left out", "count", r.unknown)
	}
	if len(r.refused) > 0 {
		// A newer state's (a secret changed since the one applied), or a hacked server's
		a.Log.Warn("the server gave secrets' values that aren't the ones the state names; left out", "names", r.refused)
	}
	if len(r.notText) > 0 {
		a.Log.Warn("the server gave secrets' values that aren't text; left out", "names", r.notText)
	}
	raw, err := json.Marshal(heldSecrets{Hash: hash, Secrets: keep}, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	sealed, err := a.protect(raw)
	if err != nil {
		return nil, fmt.Errorf("sealing the secrets: %w", err)
	}
	return sealed, nil
}

func (a *Agent) protect(b []byte) ([]byte, error) {
	if a.Protect == nil {
		return b, nil
	}
	return a.Protect(b)
}

// secretsHash is the state the secrets kept are for ("" for none, or none that can be read).
func (a *Agent) secretsHash() string {
	h, err := readSecrets(a.Dir, a.Unprotect)
	if err != nil {
		return ""
	}
	return h.Hash
}

// readSecrets reads the secrets kept, unsealed by unprotect (nil: kept as they are).
func readSecrets(dir string, unprotect func([]byte) ([]byte, error)) (*heldSecrets, error) {
	b, err := os.ReadFile(filepath.Join(dir, SecretsFile))
	if err != nil {
		return nil, err
	}
	if unprotect != nil {
		if b, err = unprotect(b); err != nil {
			return nil, fmt.Errorf("unsealing the secrets: %w", err)
		}
	}
	var h heldSecrets
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("%s: %w", SecretsFile, err)
	}
	return &h, nil
}

// copySecrets are the values kept for the state applied (hash), as text: none when they are another state's.
func copySecrets(dir, hash string, unprotect func([]byte) ([]byte, error)) (map[string]string, error) {
	h, err := readSecrets(dir, unprotect)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	if h.Hash != hash {
		return out, nil
	}
	for _, n := range slices.Sorted(maps.Keys(h.Secrets)) {
		if v := h.Secrets[n].Value; utf8.Valid(v) {
			out[n] = string(v)
		}
	}
	return out, nil
}
