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

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/verify"
)

// The secrets' values on the computer (stage 4b-3, docs/state.md): the agent fetches those its computer's scripts
// declare with the state it applies, checks each against the state's hash (a hacked server can read them, not
// change them), and keeps them in its folder, sealed for SYSTEM (DPAPI on Windows: Agent.Protect). The payload gets
// them from `wmanager-agent verify -secrets`, each script only those it declares.

// SecretsFile is the secrets' values kept, in the agent's folder.
const SecretsFile = "secrets.bin"

// heldSecrets is what SecretsFile keeps, sealed: the values for the state applied (its statement's hash).
type heldSecrets struct {
	Hash    string            `json:"hash"`
	Secrets map[string][]byte `json:"secrets"`
}

// fetchSecrets fetches the values of the secrets for the state st (whose statement's hash is hash) and keeps those
// that check: a value the state doesn't name, or that isn't the one it names, is left out and said (the script that
// declares it doesn't run).
func (a *Agent) fetchSecrets(ctx context.Context, st *verify.State, hash string) error {
	list, err := a.Client.Secrets(ctx)
	if client.Status(err) == http.StatusNotFound {
		list, err = nil, nil // a server before secrets were given: none, as when it withholds them
	}
	if err != nil {
		return fmt.Errorf("the secrets: %w", err)
	}
	held := heldSecrets{Hash: hash, Secrets: map[string][]byte{}}
	for _, s := range list {
		want, ok := st.Secrets[s.Name]
		switch {
		case !ok:
			a.Log.Warn("the server gave a secret the state doesn't name; left out", "name", s.Name)
		case verify.SecretHash(st.Company, s.Name, s.Salt, s.Value) != want:
			a.Log.Error("the server gave a secret's value that isn't the state's; left out", "name", s.Name)
		default:
			held.Secrets[s.Name] = s.Value
		}
	}
	raw, err := json.Marshal(held, json.Deterministic(true))
	if err != nil {
		return err
	}
	sealed, err := a.protect(raw)
	if err != nil {
		return fmt.Errorf("sealing the secrets: %w", err)
	}
	return writeRaw(a.Dir, SecretsFile, sealed)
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
		out[n] = string(h.Secrets[n])
	}
	return out, nil
}
