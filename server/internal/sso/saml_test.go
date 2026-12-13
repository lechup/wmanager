package sso_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/sso"
	"github.com/lechup/wmanager/server/internal/sso/ssotest"
	"github.com/lechup/wmanager/server/internal/store"
)

// A SAML connection (v1.3, requirement 20b): its metadata read from its address when saved, and again only when the
// address changes or its administrators ask; or pasted; its entity id the connection's issuer; a key of the panel's
// own made at its first save as SAML's, kept until it becomes OIDC's; the panel's metadata of it public; its sign-in
// starts.
func TestSAMLConnections(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p := ssotest.NewSAML(t)
	client := p.Client()
	f := sso.Form{Kind: sso.KindSAML, Name: "Keycloak SAML", MetadataURL: p.MetadataURL, GroupsClaim: "groups",
		MFAAcr: []string{"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"}, MFAAmr: []string{"otp"}, ClientID: "x",
		ClientSecret: "never-kept", Issuer: "https://ignored.example.com", Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}}}

	// Refused: neither metadata nor its address, both, an address not https://, an attribute of two words, another kind
	for field, mod := range map[string]func(*sso.Form){
		"metadata":        func(f *sso.Form) { f.MetadataURL = "" },
		"metadata_url":    func(f *sso.Form) { f.MetadataURL = "http://idp.example.com/md" },
		"email_attribute": func(f *sso.Form) { f.EmailAttribute = "two words" },
		"kind":            func(f *sso.Form) { f.Kind = "ldap" },
	} {
		g := f
		mod(&g)
		var bad *sso.BadError
		if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); !errors.As(err, &bad) || bad.Field != field {
			t.Errorf("%s: %v", field, err)
		}
	}
	g := f
	g.MetadataXML = string(p.Metadata(t))
	var bad *sso.BadError
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); !errors.As(err, &bad) || bad.Field != "metadata" || !strings.Contains(bad.Err.Error(), "not both") {
		t.Errorf("both: %v", err)
	}
	g = f
	g.MetadataURL = p.Server.URL + "/nope"
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); !errors.As(err, &bad) || bad.Field != "metadata" || bad.Err.Error() != "the address answered 404" {
		t.Errorf("an address not found: %v", err)
	}
	if p.Reads() != 0 {
		t.Fatalf("read before saving: %d", p.Reads())
	}

	// Saved from its address: read once, the entity id its issuer, no client, no amr
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	c, _, err := sso.Get(ctx, e.s, e.admin, e.acme)
	sum := sha256.Sum256(p.Metadata(t))
	if err != nil || c.Kind != sso.KindSAML || c.Issuer != p.EntityID || c.ClientID != "" || len(c.MFAAmr) != 0 || c.MetadataURL != p.MetadataURL ||
		c.MetadataReadAt == nil || c.MetadataSHA256 != hex.EncodeToString(sum[:]) || len(c.MFAAcr) != 1 || p.Reads() != 1 {
		t.Fatalf("saved: %+v %v (%d reads)", c, err, p.Reads())
	}
	var secret *string
	var key []byte
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT client_secret FROM sso_connections WHERE id = $1`, c.ID).Scan(&secret); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT key FROM sso_saml_keys WHERE connection_id = $1`, c.ID).Scan(&key)
	}); err != nil || secret != nil || len(key) == 0 {
		t.Fatalf("kept: %v %v", secret, err)
	}

	// The panel's metadata of it, public; none for a connection not SAML's
	md, err := sso.SAMLMetadata(ctx, e.s, c.ID, "https://wm.example.com")
	var ed saml.EntityDescriptor
	if err != nil || xml.Unmarshal(md, &ed) != nil || ed.EntityID != "https://wm.example.com"+sso.SAMLMetadataPath(c.ID) ||
		ed.SPSSODescriptors[0].AssertionConsumerServices[0].Location != "https://wm.example.com"+sso.SAMLACSPath {
		t.Fatalf("the panel's metadata: %v %.2000s", err, md)
	}
	if _, err := sso.SAMLMetadata(ctx, e.s, "00000000-0000-0000-0000-000000000000", "https://wm.example.com"); !errors.Is(err, sso.ErrNone) {
		t.Errorf("no connection: %v", err)
	}
	if _, err := sso.SAMLMetadata(ctx, e.s, "not-a-uuid", "https://wm.example.com"); !errors.Is(err, sso.ErrNone) {
		t.Errorf("not an id: %v", err)
	}

	// Saved again, the same address: not read, the key kept; the provider's new keys are read only when asked
	p.Rotate(t)
	g = f
	g.Name = "Keycloak"
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	c2, _, _ := sso.Get(ctx, e.s, e.admin, e.acme)
	if p.Reads() != 1 || c2.MetadataSHA256 != c.MetadataSHA256 || !c2.MetadataReadAt.Equal(*c.MetadataReadAt) || c2.Name != "Keycloak" {
		t.Fatalf("saved again: %+v (%d reads)", c2, p.Reads())
	}
	if err := sso.Reread(ctx, e.s, client, e.person, e.acme, now); !errors.Is(err, sso.ErrNotAdmin) {
		t.Errorf("a person reads again: %v", err)
	}
	if err := sso.Reread(ctx, e.s, client, e.admin, e.acme, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	c3, _, _ := sso.Get(ctx, e.s, e.admin, e.acme)
	sum = sha256.Sum256(p.Metadata(t))
	if p.Reads() != 2 || c3.MetadataSHA256 != hex.EncodeToString(sum[:]) || c3.Name != "Keycloak" || len(c3.Mapping) != 1 {
		t.Fatalf("read again: %+v (%d reads)", c3, p.Reads())
	}
	var key2 []byte
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT key FROM sso_saml_keys WHERE connection_id = $1`, c.ID).Scan(&key2)
	}); err != nil || string(key2) != string(key) {
		t.Fatalf("the key changed: %v", err)
	}

	// Pasted: no address kept, nothing to read again
	g = f
	g.MetadataURL, g.MetadataXML = "", string(p.Metadata(t))
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := sso.Get(ctx, e.s, e.admin, e.acme); c.MetadataURL != "" || p.Reads() != 2 {
		t.Fatalf("pasted: %+v", c)
	}
	if err := sso.Reread(ctx, e.s, client, e.admin, e.acme, now); !errors.Is(err, sso.ErrNone) {
		t.Errorf("pasted, read again: %v", err)
	}
	// Saved with neither: the metadata kept
	g.MetadataXML = ""
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); err != nil {
		t.Fatalf("kept: %v", err)
	}

	// Its sign-in starts (20b's second part: TestSAMLSignIn)
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if st, err := sso.Start(ctx, e.s, client, "a@acme.example", "", "https://wm.example.com/signin/sso/callback", false, now); err != nil || !st.SAML {
		t.Errorf("a SAML sign-in: %+v %v", st, err)
	}

	// An identity of the SAML connection, and the owner's consent to link through it
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO sso_identities (connection_id, issuer, subject, account_id, created_at) VALUES ($1, $2, 's1', $3, now())`,
			c.ID, p.EntityID, e.admin); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO sso_link_consents (account_id, connection_id, issuer, given_by, given_at, expires_at)
		                        VALUES ($1, $2, $3, $4, now(), now() + interval '7 days')`, e.person, c.ID, p.EntityID, e.owner)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// OIDC's: the secret given again, the key gone, the domain to approve again, the identities and consents gone
	// (another kind, another provider)
	srv, issuer := provider(t)
	o := sso.Form{Kind: sso.KindOIDC, Name: "Keycloak", Issuer: issuer, ClientID: "wmanager", Mapping: f.Mapping}
	if err := sso.Set(ctx, e.s, srv.Client(), e.admin, e.acme, o, now); !errors.As(err, &bad) || bad.Field != "client_secret" {
		t.Fatalf("OIDC's without a secret: %v", err)
	}
	o.ClientSecret = "s3cret"
	if err := sso.Set(ctx, e.s, srv.Client(), e.admin, e.acme, o, now); err != nil {
		t.Fatal(err)
	}
	c4, domains, _ := sso.Get(ctx, e.s, e.admin, e.acme)
	if c4.Kind != sso.KindOIDC || c4.ID != c.ID || c4.MetadataURL != "" || c4.MetadataReadAt != nil || c4.EmailAttribute != "" ||
		len(domains) != 1 || domains[0].ApprovedAt != nil {
		t.Fatalf("OIDC's: %+v %+v", c4, domains)
	}
	if _, err := sso.SAMLMetadata(ctx, e.s, c.ID, "https://wm.example.com"); !errors.Is(err, sso.ErrNone) {
		t.Errorf("OIDC's metadata: %v", err)
	}
	var keys int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM sso_saml_keys`).Scan(&keys)
	}); err != nil || keys != 0 {
		t.Fatalf("keys: %d %v", keys, err)
	}
	var left int
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM sso_identities) + (SELECT count(*) FROM sso_link_consents)`).Scan(&left)
	}); err != nil || left != 0 {
		t.Fatalf("identities and consents left: %d %v", left, err)
	}
	// SAML's again: a new key, the metadata given again (none kept from before)
	g = f
	g.MetadataURL = ""
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); !errors.As(err, &bad) || bad.Field != "metadata" {
		t.Fatalf("SAML's again without metadata: %v", err)
	}
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if c5, _, _ := sso.Get(ctx, e.s, e.admin, e.acme); c5.Kind != sso.KindSAML || c5.Issuer != p.EntityID || c5.ClientID != "" {
		t.Fatalf("SAML's again: %+v", c5)
	}

	// The audit log: the kind, the metadata's address and hash, never the metadata or a secret
	var found bool
	for _, l := range entries(t, e.s, audit.CompanyChain(e.acme)) {
		if strings.HasPrefix(l, "sso.connection.set") && strings.Contains(l, `"kind":"saml"`) {
			found = true
			if !strings.Contains(l, `"metadata_sha256":"`) || strings.Contains(l, "EntityDescriptor") || strings.Contains(l, "never-kept") {
				t.Errorf("an entry: %s", l)
			}
		}
	}
	if !found {
		t.Errorf("no SAML entry: %q", entries(t, e.s, audit.CompanyChain(e.acme)))
	}
}

// An OIDC sign-in under way when its connection becomes SAML's, the entity id the same as the issuer (Keycloak's
// realm is both): refused, another provider.
func TestSAMLKindChangeMidSignIn(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	op := ssotest.New(t, "wmanager", "s3cret")
	f := sso.Form{Name: "Keycloak", Issuer: op.Issuer, ClientID: "wmanager", ClientSecret: "s3cret", Mapping: []sso.Rule{{Group: "g", Role: sso.RoleAdmin}}}
	if err := sso.Set(ctx, e.s, op.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	st, err := sso.Start(ctx, e.s, op.Client(), "a@acme.example", "", redirect, false, now)
	if err != nil {
		t.Fatal(err)
	}
	sp := ssotest.NewSAML(t)
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(sp.Metadata(t), &ed); err != nil {
		t.Fatal(err)
	}
	ed.EntityID = op.Issuer
	md, err := xml.Marshal(ed)
	if err != nil {
		t.Fatal(err)
	}
	if err := sso.Set(ctx, e.s, sp.Client(), e.admin, e.acme, sso.Form{Kind: sso.KindSAML, Name: "Keycloak", MetadataXML: string(md),
		Mapping: f.Mapping}, now); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := sso.Get(ctx, e.s, e.admin, e.acme); c.Issuer != op.Issuer || c.Kind != sso.KindSAML {
		t.Fatalf("SAML's: %+v", c)
	}
	cb, _ := url.Parse(op.Authorize(t, st.URL, map[string]any{"sub": "s1", "email": "a@acme.example", "groups": []string{"g"}}))
	if _, err := sso.Finish(ctx, e.s, op.Client(), st.State, cb.Query().Get("code"), redirect, now); !errors.Is(err, sso.ErrConnectionGone) {
		t.Fatalf("SAML's now: %v", err)
	}
}

// Two administrators at once: one saves the connection as its page showed it (the metadata kept, from address X)
// while another reads it from address Y: the first save, judged by X, is refused rather than keep X with Y's
// metadata.
func TestSAMLSaveRace(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	p, p2 := ssotest.NewSAML(t), ssotest.NewSAML(t)
	f := sso.Form{Kind: sso.KindSAML, Name: "IdP", MetadataURL: p.MetadataURL, Mapping: []sso.Rule{{Group: "g", Role: sso.RoleAdmin}}}
	if err := sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	c, _, _ := sso.Get(ctx, e.s, e.admin, e.acme)

	// The other administrator's save, under way: the row locked, address Y and its metadata written
	locked, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE sso_connections SET saml_metadata_url = $2, saml_metadata = $3, issuer = $4 WHERE id = $1`,
				c.ID, p2.MetadataURL, string(p2.Metadata(t)), p2.EntityID); err != nil {
				close(locked)
				return err
			}
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	errc := make(chan error, 1)
	go func() {
		g := f
		g.Name = "IdP renamed"
		errc <- sso.Set(ctx, e.s, p.Client(), e.admin, e.acme, g, now)
	}()
	// Wait until the first save waits for the row
	for i := 0; ; i++ {
		var waiting int
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting)
		}); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if i > 200 {
			t.Fatal("the save never waited for the row")
		}
		time.Sleep(50 * time.Millisecond)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var bad *sso.BadError
	if err := <-errc; !errors.As(err, &bad) || bad.Field != "metadata" || !strings.Contains(bad.Err.Error(), "meanwhile") {
		t.Fatalf("the first save: %v", err)
	}
	if c, _, _ := sso.Get(ctx, e.s, e.admin, e.acme); c.MetadataURL != p2.MetadataURL || c.Issuer != p2.EntityID || c.Name != "IdP" {
		t.Fatalf("kept: %+v", c)
	}
	if p.Reads() != 1 {
		t.Fatalf("reads: %d", p.Reads())
	}
}
