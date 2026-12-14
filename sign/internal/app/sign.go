package app

import (
	"crypto/sha256"
	"errors"

	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/sign/internal/fido"
	"github.com/lechup/wmanager/sign/internal/home"
	"github.com/lechup/wmanager/verify"
)

// device opens the security key and reads its PIN, when it has one, typed and kept nowhere.
func (a *App) device() (fido.Device, string, error) {
	d, err := a.OpenDevice()
	if err != nil {
		return nil, "", err
	}
	a.say("key.using", show.Visible(d.Name()))
	if !d.NeedsPIN() {
		return d, "", nil
	}
	pin, err := a.ReadSecret(a.t("key.pin"))
	if err == nil && pin == "" {
		err = a.fail("err.nopin")
	}
	if err != nil {
		d.Close()
		return nil, "", err
	}
	return d, pin, nil
}

// signWith signs a statement's bytes with whichever of the allowed keys the security key holds: the keys made
// here are asked for by their credential ids; with none of them, every wmanager-sign key on it signs and the one
// that verifies against an allowed key is taken. Each signature is checked before it is used.
func (a *App) signWith(d fido.Device, pin string, raw []byte, allowed map[string]verify.PublicKey, local []home.Key) (verify.Signed, error) {
	h := sha256.Sum256(raw)
	clientData := verify.ClientDataJSON(h)
	var creds [][]byte
	for _, k := range local {
		if _, ok := allowed[k.ID]; ok && len(k.CredentialID) > 0 {
			creds = append(creds, k.CredentialID)
		}
	}
	a.say("key.touch")
	as, err := d.Assert(clientData, creds, pin)
	if errors.Is(err, fido.ErrNoCreds) && creds != nil {
		// The keys made here may be on another security key: try every one on this one.
		a.say("key.touch")
		as, err = d.Assert(clientData, nil, pin)
	}
	if errors.Is(err, fido.ErrNoCreds) {
		return verify.Signed{}, a.fail("err.nokeyhere")
	}
	if err != nil {
		return verify.Signed{}, err
	}
	byCred := map[string]string{}
	for _, k := range local {
		byCred[string(k.CredentialID)] = k.ID
	}
	for _, x := range as {
		sig := verify.Assertion{AuthenticatorData: x.AuthenticatorData, ClientDataJSON: clientData, Signature: x.Signature}
		signed := func(id string) verify.Signed {
			return verify.Signed{Statement: raw, Key: id, AuthenticatorData: x.AuthenticatorData,
				ClientDataJSON: clientData, Signature: x.Signature}
		}
		// A key made here is known by its credential id: its signature must check, and why it doesn't is said.
		if id, ok := byCred[string(x.CredentialID)]; ok {
			if pk, ok := allowed[id]; ok {
				if err := verify.CheckAssertion(h, sig, pk); err != nil {
					return verify.Signed{}, err
				}
				return signed(id), nil
			}
			continue
		}
		for id, pk := range allowed {
			if verify.CheckAssertion(h, sig, pk) == nil {
				return signed(id), nil
			}
		}
	}
	return verify.Signed{}, a.fail("err.nokeyhere")
}

// signAsAdmin signs a statement's bytes with a key of the newest admin list on the security key.
func (a *App) signAsAdmin(s *session, ch *verify.Chain, raw []byte) (verify.Signed, error) {
	// A state with a person who has an administrator's key or name is refused here, whatever signs it (a draft, a
	// state signed again, a secret's or a file's), before the key is asked for: the computers refuse it
	if st, err := verify.ParseState(raw); err == nil {
		if err := ch.PeopleApart(st); err != nil {
			return verify.Signed{}, a.fail("err.badstate", err.Error())
		}
	}
	// Drafts signed together use the security key opened for the first of them, its PIN asked once
	var d fido.Device
	var pin string
	if a.kept != nil && a.kept.d != nil {
		d, pin = a.kept.d, a.kept.pin
	} else {
		var err error
		if d, pin, err = a.device(); err != nil {
			return verify.Signed{}, err
		}
		if a.kept != nil {
			a.kept.d, a.kept.pin = d, pin
		} else {
			defer d.Close()
		}
	}
	allowed := map[string]verify.PublicKey{}
	for id, k := range ch.AdminKeys() {
		allowed[id] = k.Key
	}
	mine, err := a.myKeys(s)
	if err != nil {
		return verify.Signed{}, err
	}
	signed, err := a.signWith(d, pin, raw, allowed, mine)
	if err == nil {
		a.signatures++
	}
	return signed, err
}
