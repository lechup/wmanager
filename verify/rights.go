package verify

import (
	"slices"
	"strings"
)

// The rights the computers check (stage 4a-5, docs/architecture.md "People and their rights"): a single job is
// signed by an administrator, or by a person of the state with the right "jobs" for computers all in that person's
// units, using only the secrets the state grants that person; a person's stop only of a job that person signed.
// Groups are resolved from the state the computer holds (ViewOf): a server that moves a computer into a person's
// group widens nothing.

// JobKeys are the keys that may sign a job for the computers of the state st: the administrators' of the current
// admin list, and those of the state's people with the right "jobs".
func (c *Chain) JobKeys(st *State) map[string]Signer {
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

// StopKeys are the keys that may sign a stop: the administrators', and the state's people with the right "jobs"
// (each only for the jobs they signed: MayStop).
func (c *Chain) StopKeys(st *State) map[string]Signer { return c.JobKeys(st) }

// VerifyJobFor checks a job as VerifyJob does, signed by one of JobKeys(st), and for a person's job the person's
// rights in the state: every computer it names in the person's units, every secret it uses one the state grants
// the person. It returns the job and who signed it.
func (c *Chain) VerifyJobFor(s Signed, st *State) (*Job, Signer, error) {
	signer, err := checkSignedBy(s, c.JobKeys(st), TypeJob)
	if err != nil {
		return nil, Signer{}, err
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

// VerifyStopFor checks a stop as VerifyStop does, signed by one of StopKeys(st), and returns who signed it: a
// person's stop counts only for a job that person signed (MayStop).
func (c *Chain) VerifyStopFor(s Signed, st *State) (*Stop, Signer, error) {
	signer, err := checkSignedBy(s, c.StopKeys(st), TypeStop)
	if err != nil {
		return nil, Signer{}, err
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

// MayStop says whether a stop's signer may stop a job signed by jobSigner (its signer's name): an administrator
// any, a person only one of their own.
func MayStop(stopper Signer, jobSigner string) bool {
	return stopper.Person == nil || stopper.Name == jobSigner
}

// InUnits says whether a computer (by its id) is in a person's units in the state: named among the person's
// computers, or in one of the person's groups as the state gives the computer its groups (ViewOf: its own and the
// default ones; a computer the state doesn't list has default_new's), groups regardless of case.
func (s *State) InUnits(p *Person, id string) bool {
	if slices.Contains(p.Computers, id) {
		return true
	}
	for _, g := range s.ViewOf(id).Groups {
		if slices.ContainsFunc(p.Groups, func(pg string) bool { return strings.EqualFold(pg, g) }) {
			return true
		}
	}
	return false
}
