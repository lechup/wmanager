package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A company's removal announced from the owner's page (v1.3, requirement 26c): a date 7 to 365 days on, refused
// otherwise and for one that isn't the owner; the company's pages and the list of companies say it, its
// administrators are told to take wmanager off its computers; the date changed, then withdrawn.
func TestRemovalPanel(t *testing.T) {
	e := setup(t)
	owner := e.browser()
	owner.enroll("owner@example.com")
	owner.get("/admin")
	owner.post("/admin/company", url.Values{"name": {"Acme"}})
	acme := owner.idOf("Acme")
	admin := e.person(owner, "admin@example.com", acme, "admin")
	person := e.person(owner, "person@example.com", acme, "person")
	day := func(d int) string { return e.clock.now().UTC().AddDate(0, 0, d).Format(time.DateOnly) }

	owner.get("/admin")
	if !strings.Contains(owner.last, "Announce its removal") || !strings.Contains(owner.last, `min="`+day(7)+`" max="`+day(365)+`"`) {
		t.Fatalf("the owner's page: %.6000s", owner.last)
	}
	for _, on := range []string{day(6), day(366), "tomorrow", ""} {
		owner.get("/admin")
		if code, _ := owner.post("/admin/company/removal", url.Values{"company": {acme}, "close_on": {on}}); code != http.StatusBadRequest ||
			!strings.Contains(owner.last, "The closing date is 7 to 365 days from today.") {
			t.Fatalf("closing on %q: %d %.4000s", on, code, owner.last)
		}
	}
	admin.get("/c/" + acme)
	if code, _ := admin.post("/admin/company/removal", url.Values{"company": {acme}, "close_on": {day(30)}}); code != http.StatusNotFound {
		t.Fatalf("announced by an administrator of the company: %d", code)
	}

	owner.get("/admin")
	if code, _ := owner.post("/admin/company/removal", url.Values{"company": {acme}, "close_on": {day(7)}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "closing planned for "+day(7)+".") || !strings.Contains(owner.last, "Withdraw the announcement") {
		t.Fatalf("announced: %d %.6000s", code, owner.last)
	}
	admin.get("/c/" + acme)
	if !strings.Contains(admin.last, "its closing planned for "+day(7)+".") || !strings.Contains(admin.last, "the library&#39;s item &#34;uninstall&#34;") {
		t.Fatalf("the administrator's page: %.4000s", admin.last)
	}
	person.get("/c/" + acme)
	if !strings.Contains(person.last, "its closing planned for "+day(7)+".") || strings.Contains(person.last, "uninstall") {
		t.Fatalf("the person's page: %.4000s", person.last)
	}
	person.get("/")
	if !strings.Contains(person.last, "closing planned for "+day(7)) {
		t.Fatalf("the list of companies: %.4000s", person.last)
	}

	// The administrators' e-mail, in their words
	if got := Words("en", "notice.removal.announced.subject", "Acme", day(7)); got != "wmanager · Acme: the company is to close on "+day(7) {
		t.Fatalf("the e-mail's subject: %s", got)
	}
	if got := Words("pl", "notice.removal.announced.body", "Acme", day(7)); !strings.Contains(got, "Acme, z zamknięciem zaplanowanym na "+day(7)+".") {
		t.Fatalf("the e-mail's body: %s", got)
	}

	// Another date, then withdrawn (twice: the second changes nothing): the pages say nothing more
	owner.get("/admin")
	if code, _ := owner.post("/admin/company/removal", url.Values{"company": {acme}, "close_on": {day(40)}}); code != http.StatusOK ||
		!strings.Contains(owner.last, "closing planned for "+day(40)+".") {
		t.Fatalf("the date changed: %d %.6000s", code, owner.last)
	}
	if code, _ := owner.post("/admin/company/removal/withdraw", url.Values{"company": {acme}}); code != http.StatusOK ||
		strings.Contains(owner.last, "Removal announced") {
		t.Fatalf("withdrawn: %d %.6000s", code, owner.last)
	}
	if code, _ := owner.post("/admin/company/removal/withdraw", url.Values{"company": {acme}}); code != http.StatusOK {
		t.Fatalf("withdrawn twice: %d %.6000s", code, owner.last)
	}
	admin.get("/c/" + acme)
	if strings.Contains(admin.last, "its closing planned for") {
		t.Fatalf("withdrawn, the administrator's page: %.4000s", admin.last)
	}
}
