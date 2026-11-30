package verify

import (
	"fmt"
	"slices"
	"strings"
)

// The rights the computers check (stage 4a-5, docs/architecture.md "People and their rights"): a single job is
// signed by an administrator, or by a person of the state with the right "jobs" for computers all in that person's
// units, using only the secrets the state grants that person; a person's stop only of a job that person signed.
// Groups are resolved from the state the computer holds (ViewOf): a server that moves a computer into a person's
// group widens nothing.

// jobKeys are the keys that may sign a job for the computers of the state st: the administrators' of the current
// admin list, and those of the state's people with the right "jobs". Not exported: a person's key counts only with
// the person's rights checked (VerifyJobFor), never handed to VerifyJob.
func (c *Chain) jobKeys(st *State) map[string]Signer {
	out := c.AdminKeys()
	for i := range st.People {
		p := &st.People[i]
		if !slices.Contains(p.Rights, "jobs") {
			continue
		}
		for _, k := range p.Keys {
			if _, admin := out[k.ID]; admin {
				continue // never: peopleApart refuses such a state
			}
			if pk, err := k.PublicKey(); err == nil {
				out[k.ID] = Signer{Key: pk, Name: p.Name, Person: p}
			}
		}
	}
	return out
}

// VerifyJobFor checks a job as VerifyJob does, signed by an administrator or a person with the right "jobs", and
// for a person's job the person's rights in the state: every computer it names in the person's units, every secret
// it uses one the state grants the person. It returns the job and who signed it.
func (c *Chain) VerifyJobFor(s Signed, st *State) (*Job, Signer, error) {
	signer, err := checkSignedBy(s, c.jobKeys(st), TypeJob)
	if err != nil {
		return nil, Signer{}, fmt.Errorf("job: %w", err)
	}
	j, err := ParseJob(s.Statement)
	if err != nil {
		return nil, Signer{}, err
	}
	if err := c.company("job", j.Company); err != nil {
		return nil, Signer{}, err
	}
	if p := signer.Person; p != nil {
		for _, id := range j.Computers {
			if !st.InUnits(p, id) {
				return nil, Signer{}, bad("job: %s may not run jobs on %s", p.Name, short(id))
			}
		}
		for _, n := range j.Secrets {
			if !slices.Contains(p.Secrets, n) {
				return nil, Signer{}, bad("job: %s may not use the secret %q", p.Name, clip(n))
			}
		}
	}
	return j, signer, nil
}

// VerifyStopFor checks a stop as VerifyStop does, signed by an administrator or a person with the right "jobs", and
// returns who signed it: a person's stop counts only for a job that person signed (MayStop).
func (c *Chain) VerifyStopFor(s Signed, st *State) (*Stop, Signer, error) {
	signer, err := checkSignedBy(s, c.jobKeys(st), TypeStop)
	if err != nil {
		return nil, Signer{}, fmt.Errorf("stop: %w", err)
	}
	sp, err := ParseStop(s.Statement)
	if err != nil {
		return nil, Signer{}, err
	}
	if err := c.company("stop", sp.Company); err != nil {
		return nil, Signer{}, err
	}
	return sp, signer, nil
}

// MayStop says whether a stop's signer may stop a job signed by jobSigner: an administrator any, a person only one a
// person of their name signed (by name, regardless of case: their keys change, the name stays; an administrator's
// job, even of the same name, isn't theirs).
func MayStop(stopper, jobSigner Signer) bool {
	return stopper.Person == nil || jobSigner.Person != nil && strings.EqualFold(stopper.Name, jobSigner.Name)
}

// InUnits says whether a computer (by its id) is in a person's units in the state: one the state lists, named among
// the person's computers or in one of the person's groups as the state gives the computer its groups (ViewOf: its
// own and the default ones), groups regardless of case. A computer the state doesn't list is in no one's units: it
// may be one enrolled with a leaked token, and a person's job would bring it their secrets.
func (s *State) InUnits(p *Person, id string) bool {
	v := s.ViewOf(id)
	if !v.Listed {
		return false
	}
	if slices.Contains(p.Computers, id) {
		return true
	}
	for _, g := range v.Groups {
		if slices.ContainsFunc(p.Groups, func(pg string) bool { return strings.EqualFold(pg, g) }) {
			return true
		}
	}
	return false
}
