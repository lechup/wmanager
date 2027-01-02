// Command wmanager-agent is the agent of a computer managed by wmanager (docs/agent.md).
//
//	wmanager-agent [enroll]      enroll the computer (as an administrator), then install and start the service
//	wmanager-agent status        what the computer is enrolled as, and the service's state
//	wmanager-agent provision     provision the computer (as an administrator): the payload of the state's version,
//	                             its Provision.ps1 in this console (enroll runs it at its end)
//	wmanager-agent isolation off lift the computer's isolation (as an administrator): the firewall as it was
//	wmanager-agent isolation status  whether the computer is isolated
//	wmanager-agent uninstall     remove wmanager: the service, the key, the payload's tasks and networks, what is in
//	                             C:\ProgramData\wmanager (the isolation lifted first; -yes: nothing asked)
//	wmanager-agent activity      the helper the service starts in an employee's session while the statistics are
//	                             gathered (v1.5): a sample of the session every 5 seconds on its output
//	wmanager-agent activity-notice  the statistics' notice the service shows in an employee's session where the
//	                             sign-in can't (v1.5): its text from the input, "ok" on the output at its OK
//
// Without a command it enrolls a computer that isn't enrolled yet, and shows the status of one that is. Windows
// starts it as the service "wmanager", as SYSTEM. Nothing secret is taken on its command line: the token is typed.
package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/lechup/wmanager/agent/internal/agent"
	"github.com/lechup/wmanager/agent/internal/console"
	"github.com/lechup/wmanager/agent/internal/enroll"
	"github.com/lechup/wmanager/agent/internal/winagent"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/internal/seal"
	"github.com/lechup/wmanager/internal/show"
	"github.com/lechup/wmanager/internal/tpmkey"
	"github.com/lechup/wmanager/verify"
)

func main() {
	if is, err := svc.IsWindowsService(); err == nil && is {
		if err := winagent.RunService(); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "activity" { // as the employee: nothing of the agent's folder read
		os.Exit(winagent.ActivityHelper(os.Stdout))
	}
	if len(os.Args) == 2 && os.Args[1] == "activity-notice" { // the statistics' notice, as the employee (part 44e-3b)
		os.Exit(winagent.NoticeWindow(os.Stdin, os.Stdout))
	}
	if len(os.Args) >= 2 && (os.Args[1] == "seal" || os.Args[1] == "open") { // a script's, as SYSTEM (v1.5, part 45a-4)
		os.Exit(sealCmd(os.Args[1], os.Args[2:], os.Stdin, os.Stdout))
	}
	fs := flag.NewFlagSet("wmanager-agent", flag.ContinueOnError)
	server := fs.String("server", "", "the server's address (else asked)")
	withSecrets := fs.Bool("secrets", false, "verify: the secrets' values too (the payload's, as SYSTEM)")
	yes := fs.Bool("yes", false, "uninstall: without asking (the library's uninstall runs it so, from a task)")
	lang := fs.String("lang", "", "the language: en, de, fr, es, it, pl, nl, pt, ro, cs (else WMANAGER_LANG, else Windows')")
	fs.SetOutput(os.Stderr)
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	arg := ""
	// bios-password [new | taken <id> | held | problem <problem>]
	if cmd == "bios-password" && len(args) > 0 && slices.Contains([]string{"new", "taken", "held", "problem"}, args[0]) {
		cmd, args = cmd+" "+args[0], args[1:]
		if (cmd == "bios-password taken" || cmd == "bios-password problem") && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			arg, args = args[0], args[1:]
		}
	}
	// bios-update mark [now] | fetch | status | clear
	if cmd == "bios-update" && len(args) > 0 && slices.Contains([]string{"mark", "fetch", "status", "clear"}, args[0]) {
		cmd, args = cmd+" "+args[0], args[1:]
		if cmd == "bios-update mark" && len(args) > 0 && args[0] == "now" {
			arg, args = args[0], args[1:]
		}
	}
	if cmd == "isolation" { // isolation off | status
		sub := ""
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			sub, args = args[0], args[1:]
		}
		cmd += " " + sub
	}
	c := console.New("")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		c.Say("usage")
		os.Exit(2)
	}
	c.Lang = console.Language(*lang)
	code := run(c, cmd, arg, *server, *withSecrets, *yes)
	if cmd != "update-check" && !strings.HasPrefix(cmd, "bios-") && !*yes { // a task or an item runs it
		pauseIfOwnConsole(c)
	}
	os.Exit(code)
}

func run(c *console.Console, cmd, arg, server string, withSecrets, yes bool) int {
	dir, err := winagent.Folder()
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	if cmd == "" {
		cmd = "enroll"
		if _, err := agent.ReadIdentity(dir); err == nil {
			cmd = "status"
		}
	}
	switch cmd {
	case "enroll":
		return enrollCmd(c, dir, server)
	case "status":
		return status(c, dir)
	case "uninstall":
		return uninstall(c, dir, yes)
	case "verify":
		return verifyCmd(dir, withSecrets)
	case "update-check": // the task an update made runs it, from the old program (docs/agent.md "Updates")
		if err := winagent.UpdateCheck(); err != nil {
			fmt.Fprintln(os.Stderr, "wmanager-agent update-check:", err)
			return 1
		}
		return 0
	case "provision":
		name := ""
		if id, err := agent.ReadIdentity(dir); err == nil {
			name = id.Name
		}
		return provisionCmd(c, dir, name)
	case "bitlocker-keys":
		return bitlockerKeys(c, dir)
	case "bios-password", "bios-password new", "bios-password taken", "bios-password held", "bios-password problem":
		return biosPasswordCmd(dir, strings.TrimPrefix(strings.TrimPrefix(cmd, "bios-password"), " "), arg)
	case "bios-update mark", "bios-update fetch", "bios-update status", "bios-update clear":
		return biosUpdateCmd(dir, strings.TrimPrefix(cmd, "bios-update "), arg == "now")
	case "isolation off":
		return isolationOff(c)
	case "isolation status", "isolation ":
		return isolationStatus(c)
	case "service":
		c.Say("usage") // only Windows starts the service
		return 2
	}
	c.Say("usage")
	return 2
}

// maxSealedIn is the largest sealed blob `open` reads: a secret of seal.MaxSecret in base64, with the rest.
const maxSealedIn = 256 << 10

// sealCmd seals a secret (stdin) for the scripts' secrets of a name and a job to computers of the state, or opens one
// sealed to this computer (v1.5, part 45a-4; docs/agent.md "The sealing keys"), for a script run as SYSTEM. Its
// errors are for the script's log: in English, on stderr. Exit codes: 0 done, 1 refused or failed, 2 usage, 3 sealed
// to some of the computers only (those left out on stderr, and in the output's unsealed).
func sealCmd(cmd string, args []string, in io.Reader, out io.Writer) int {
	fail := func(code int, err error) int {
		fmt.Fprintf(os.Stderr, "wmanager-agent %s: %v\n", cmd, err)
		return code
	}
	switch {
	case cmd == "seal" && len(args) < 3:
		return fail(2, errors.New("seal <name> <job> <computer id>...: the secret on stdin"))
	case cmd == "open" && len(args) != 2:
		return fail(2, errors.New("open <name> <job>: the sealed secret on stdin"))
	}
	if _, err := agent.ScriptPurpose(args[0]); err != nil {
		return fail(2, err)
	}
	if system, err := winagent.RunningAsSystem(); err != nil || !system {
		return fail(1, errors.New("runs as SYSTEM only (a script's)"))
	}
	dir, err := winagent.Folder()
	if err != nil {
		return fail(1, err)
	}
	managed, err := winagent.ManagedFolder()
	if err == nil {
		err = winagent.CheckCopy(managed)
	}
	if err != nil {
		return fail(1, err)
	}
	a, err := winagent.LoadAgent(dir)
	if err != nil {
		return fail(1, err)
	}
	a.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	limit := int64(seal.MaxSecret)
	if cmd == "open" {
		limit = maxSealedIn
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
		k, err := winagent.OpenSealKey()
		if err != nil {
			return fail(1, err)
		}
		defer k.Close()
		secret, err := a.OpenForScripts(managed, args[0], args[1], s, k.Decrypt)
		if err != nil {
			return fail(1, err)
		}
		out.Write(secret)
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sealed, unsealed, err := a.SealForScripts(ctx, managed, args[0], args[1], args[2:], b)
	if err != nil {
		return fail(1, err)
	}
	if sealed == nil {
		sealed = []seal.Sealed{}
	}
	if unsealed == nil {
		unsealed = []agent.Unsealed{}
	}
	j, err := json.Marshal(struct {
		Sealed   []seal.Sealed    `json:"sealed"`
		Unsealed []agent.Unsealed `json:"unsealed"`
	}{sealed, unsealed}, json.Deterministic(true))
	if err != nil {
		return fail(1, err)
	}
	out.Write(append(j, '\n'))
	for _, u := range unsealed {
		fmt.Fprintf(os.Stderr, "wmanager-agent seal: not sealed to %s: %s\n", u.Computer, u.Why)
	}
	if len(unsealed) > 0 {
		return 3
	}
	return 0
}

// verifyCmd checks the verified copy for the payload, which runs it as SYSTEM before it acts on the copy, and prints
// the computer's view of it as JSON (agent.Copy), the secrets' values too with -secrets (SYSTEM's: only SYSTEM can
// unseal them). Its errors are for the payload's log: in English, on stderr.
func verifyCmd(dir string, withSecrets bool) int {
	managed, err := winagent.ManagedFolder()
	if err == nil {
		err = winagent.CheckFolder(dir)
	}
	if err == nil {
		err = winagent.CheckCopy(managed)
	}
	var c *agent.Copy
	if err == nil {
		c, err = agent.VerifySecrets(dir, managed, withSecrets, winagent.Unprotect)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "wmanager-agent verify:", err)
		return 1
	}
	out, err := json.Marshal(c, json.Deterministic(true))
	if err != nil {
		fmt.Fprintln(os.Stderr, "wmanager-agent verify:", err)
		return 1
	}
	os.Stdout.Write(append(out, '\n'))
	return 0
}

func elevated(c *console.Console) bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return true
	}
	c.Say("err.admin")
	return false
}

func enrollCmd(c *console.Console, dir, server string) int {
	if !elevated(c) {
		return 1
	}
	// Before anything else: the program put under Program Files is copied from this file, held so that no one can
	// put another in its place while the person types
	self, err := winagent.HoldSelf()
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	defer self.Close()
	if _, err := agent.ReadIdentity(dir); err == nil {
		if winagent.ServiceState() == "running" {
			c.Say("err.enrolled")
			status(c, dir)
			return 1
		}
		// Enrolled, the service not installed (it failed after the enrollment): install it now
		if err := winagent.OwnFiles(dir); err != nil {
			c.Say("err.generic", err.Error())
			return 1
		}
		a, err := winagent.LoadAgent(dir)
		if err != nil {
			c.Say("err.generic", show.Clip(err.Error(), 300))
			return 1
		}
		a.Client.Key.(*tpmkey.Key).Close()
		return install(c, self)
	}
	// A tagged installer carries the server, the token and the company's chain (checked against the fingerprint)
	tag, err := readTag(self)
	if err != nil {
		c.Say("err.badtag", show.Clip(err.Error(), 200))
		return 1
	}
	if err := winagent.EnsureFolder(dir); err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	key, tpmErr, err := winagent.KeyForEnrollment(dir)
	if errors.Is(err, winagent.ErrNoTPM) {
		c.Say("err.notpm", show.Clip(tpmErr.Error(), 200))
		return 1
	}
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	defer key.Close()
	kind := show.Visible(key.PlatformType())
	if kind == "" {
		kind = "TPM"
	}
	name, _ := os.Hostname()
	_, err = enroll.Run(context.Background(), enroll.Setup{Console: c, Dir: dir, Key: key, KeyTPM: kind,
		KeyStore: key.Provider, Server: server, Name: name, Tag: tag})
	if err != nil {
		return 1
	}
	// What the enrollment wrote is the administrators', whoever ran it; then the folder as the service will check it
	if err := winagent.OwnFiles(dir); err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	if err := winagent.CheckFolder(dir); err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	if code := install(c, self); code != 0 {
		return code
	}
	// Then the computer is provisioned, in this console (architecture step 5)
	id, err := agent.ReadIdentity(dir)
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	return provisionCmd(c, dir, id.Name)
}

// provisionCmd provisions the computer (stage 7a, decided 2026-12-01): once the service has applied the company's
// state and fetched its version's payload, checked three ways (10 minutes at most), the payload is unpacked in the
// agent's folder and its Provision.ps1 runs in this console. A state that names no files of its version stops it.
func provisionCmd(c *console.Console, dir, name string) int {
	if !elevated(c) {
		return 1
	}
	managed, err := winagent.ManagedFolder()
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	c.Say("provision.waiting")
	var cp *agent.Copy
	for deadline := time.Now().Add(10 * time.Minute); ; time.Sleep(3 * time.Second) {
		err = winagent.CheckFolder(dir)
		if err == nil {
			err = winagent.CheckCopy(managed)
		}
		if err == nil {
			cp, err = agent.Verify(dir, managed)
		}
		if err == nil && cp.ReleaseZip != "" {
			break
		}
		if err == nil && cp.Version.Files[agent.ReleaseZip(cp.Version.Name)] == "" {
			c.Say("provision.nofiles", show.Visible(cp.Version.Name))
			return 1
		}
		if time.Now().After(deadline) {
			why := "the payload isn't fetched yet"
			if err != nil {
				why = err.Error()
			}
			c.Say("provision.timeout", show.Clip(why, 300))
			return 1
		}
	}
	dest := filepath.Join(filepath.Dir(cp.ReleaseZip), "unpacked")
	if err := winagent.Unpack(cp.ReleaseZip, dest); err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	defer os.RemoveAll(dest)
	c.Say("provision.running", show.Visible(cp.Version.Name))
	code, err := winagent.RunProvision(dest, name, string(c.Lang))
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	return code
}

func install(c *console.Console, self *os.File) int {
	if err := winagent.Install(self); err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	c.Say("service.installed", winagent.ServiceName)
	return 0
}

func status(c *console.Console, dir string) int {
	id, err := agent.ReadIdentity(dir)
	if errors.Is(err, agent.ErrNotEnrolled) {
		c.Say("status.notenrolled")
		return 1
	}
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	fingerprint := "?"
	held := c.T("status.nostate")
	lists := 0
	if a, err := winagent.LoadAgent(dir); err == nil {
		fingerprint = verify.Fingerprint(a.Chain().Company)
		lists = len(a.Held.Lists)
		if a.Held.State != nil {
			held = c.T("status.position", a.Held.Serial, a.Held.Admins)
		}
	} else if windows.GetCurrentProcessToken().IsElevated() {
		c.Say("err.generic", show.Clip(err.Error(), 300))
	}
	short := id.Computer // an identity file not as enrollment writes it (a short id) says so, no panic
	if len(short) > 8 {
		short = short[:8]
	}
	c.Say("status.enrolled", show.Visible(id.Name), show.Visible(short), fingerprint, show.Visible(id.Server))
	c.Say("status.held", lists, held)
	c.Say("status.service", winagent.ServiceName, winagent.ServiceState())
	if iso, err := winagent.Isolated(); err == nil && iso != nil {
		c.Say("isolation.on", iso.At.Local().Format("2006-01-02 15:04"))
	}
	return 0
}

func uninstall(c *console.Console, dir string, yes bool) int {
	if !elevated(c) {
		return 1
	}
	if !yes { // -yes: the library's uninstall, from a task nobody watches (v1.3, 26c)
		word := c.T("word.yes")
		a, err := c.Ask("uninstall.confirm", word)
		if err != nil || !strings.EqualFold(console.Plain(a), console.Plain(word)) {
			c.Say("uninstall.cancelled")
			return 1
		}
	}
	// An isolated computer is let out first (its record lost too): no agent would be left to lift it
	if code := liftIsolation(c, true); code != 0 {
		winagent.RecordUninstall(errors.New("the isolation wasn't lifted: nothing was removed"))
		return code
	}
	// wmanager's folder checked first, so its scripts run and it is emptied only when it is wmanager's (one there
	// that isn't put aside). Then the payload's tasks (those running stopped), so none starts while the
	// rest goes; the network profiles it made; the agent; then what is in C:\ProgramData\wmanager (the scripts, the
	// verified copy, the logs, the undo journal), once a run of the payload under way has ended. The folder itself
	// stays, the administrators' (decided 2026-12-15), as do the administrator account and provisioning's changes.
	// Each step is tried; the end goes to Windows' Application log (v1.3, 26c)
	root, err := winagent.Root()
	if err != nil {
		c.Say("err.generic", err.Error())
		winagent.RecordUninstall(err)
		return 1
	}
	var errs []error
	var notes []string
	lib := ""
	claimed, err := winagent.ClaimRoot(root)
	errs = append(errs, err)
	if claimed != nil {
		if claimed.Aside != "" {
			notes = append(notes, "a folder there that wasn't wmanager's was put aside: "+claimed.Aside)
		}
		lib, err = claimed.Lib()
		errs = append(errs, err)
	}
	errs = append(errs, winagent.RemoveTasks(), winagent.RemoveProfiles(root, lib))
	errs = append(errs, winagent.Uninstall(), winagent.DeleteKey())
	// With the agent stopped, what the statistics' gathering set in Windows set back (its audit settings, the print
	// log) and its notice taken off the sign-in, as the agent's folder keeps them, before the folder goes (v1.5)
	errs = append(errs, winagent.SetBackSources(winagent.ActivityDir(dir), slog.New(slog.DiscardHandler)),
		winagent.ClearLegalNotice(dir))
	// What is under wmanager's folder only once it is checked as wmanager's: none of it removed through a link
	// somebody put in a folder that isn't
	if claimed != nil {
		// What holds a lock in the agent's folder ended first (a run of the payload, an event script, an item changing
		// the BIOS): the locks are files in it, removed with it
		errs = append(errs, winagent.RemoveAgentFolder(dir, 2*time.Minute))
		if managed, err := winagent.ManagedFolder(); err != nil {
			errs = append(errs, err)
		} else { // the verified copy, one half made, those set aside
			errs = append(errs, winagent.RemoveFolder(managed), winagent.RemoveFolder(managed+".new"))
			aside, _ := filepath.Glob(managed + ".old-*")
			for _, a := range aside {
				errs = append(errs, winagent.RemoveFolder(a))
			}
		}
		errs = append(errs, claimed.Empty())
	}
	err = errors.Join(errs...)
	winagent.RecordUninstall(err, notes...)
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	c.Say("uninstall.done")
	return 0
}

// isolationStatus says whether the computer is isolated, and how to lift it.
func isolationStatus(c *console.Console) int {
	iso, err := winagent.Isolated()
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	if iso == nil {
		c.Say("isolation.none")
		return 0
	}
	c.Say("isolation.on", iso.At.Local().Format("2006-01-02 15:04"))
	return 0
}

// bitlockerKeys gives the server the recovery passwords of the computer's fixed drives now (v1.2, requirement 27), as
// the service does by itself, and says which ones the server holds: their ids, never a password.
func bitlockerKeys(c *console.Console, dir string) int {
	if !elevated(c) {
		return 1
	}
	a, err := winagent.LoadAgent(dir)
	if err != nil {
		c.Say("err.generic", err.Error())
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	readAt := time.Now() // before the read: the server takes no set read before the one it took last
	keys, unread, err := winagent.ReadBitLockerKeys(ctx)
	if err != nil {
		c.Say("bitlocker.notread", err.Error())
		return 1
	}
	held, err := a.Client.SendBitLockerKeys(ctx, keys, unread, readAt)
	if err != nil {
		c.Say("bitlocker.notsent", err.Error())
		return 1
	}
	if len(keys) == 0 && len(unread) == 0 {
		c.Say("bitlocker.none")
	}
	missing := false
	for _, k := range keys {
		if slices.Contains(held, k.Protector) {
			c.Say("bitlocker.held", k.Drive, k.Protector)
		} else {
			c.Say("bitlocker.missing", k.Drive, k.Protector)
			missing = true
		}
	}
	for _, d := range unread {
		c.Say("bitlocker.unread", d)
	}
	if missing || len(unread) > 0 { // a key not on the server, or a drive whose keys weren't read: not done
		return 1
	}
	return 0
}

// biosPasswordCmd is the library's items' (run as SYSTEM, which alone unseals it): the computer's own BIOS password
// (v1.4, part 33c-2), as JSON on stdout, {"current": {"id", "password", "taken"}, "pending": {"id", "password"},
// "earlier": [{"id", "password"}]}, which the item keeps in a variable, trying them in turn; "new" makes a new
// pending one when none is (the job bios-password-new, a new one after a BIOS update), "taken <id>" says the BIOS
// took the pending one (0 too when the server isn't told yet: the service tells it). "held" (part 33c-4: the items
// that set the BIOS, wake-on-lan) prints what it holds, nothing made, asked or sent: the current one whole, the pending
// and the earlier ones by their ids only. "problem <problem>" tells the server why the item can't set it
// (agentproto.BIOSPasswordProblems; none: cleared), 75 when not told. Exit code 75 while the server doesn't hold a new
// one, or the service holds the kept ones (the item exits 75, its next run takes the same one), 1 on an error, 2 on a
// wrong call; the errors for the payload's log, in English, on stderr, never a password.
func biosPasswordCmd(dir, sub, id string) int {
	fail := func(code int, err error) int {
		fmt.Fprintln(os.Stderr, "wmanager-agent bios-password:", err)
		return code
	}
	if system, err := winagent.RunningAsSystem(); err != nil || !system {
		return fail(1, errors.New("runs as SYSTEM only (the library's items)"))
	}
	if sub == "taken" && id == "" {
		return fail(2, errors.New("taken: which one (its id)"))
	}
	if sub == "problem" {
		if id == "none" {
			id = ""
		} else if id == "" || !agentproto.ValidBIOSPasswordProblem(id) {
			return fail(2, fmt.Errorf("problem: one of %s, or none", strings.Join(agentproto.BIOSPasswordProblems, ", ")))
		}
	}
	a, err := winagent.LoadAgent(dir)
	if err != nil {
		return fail(1, err)
	}
	a.Protect, a.Unprotect, a.LockBIOS = winagent.Protect, winagent.Unprotect, winagent.BIOSLock
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch sub {
	case "problem":
		if err := a.BIOSPasswordProblem(ctx, id); err != nil {
			return fail(75, err)
		}
		return 0
	case "held":
		p, err := a.BIOSPasswordHeld()
		if errors.Is(err, winagent.ErrBIOSBusy) {
			return fail(75, err)
		} else if err != nil {
			return fail(1, err)
		}
		return printJSON(p, fail)
	}
	if sub == "taken" {
		switch err := a.BIOSPasswordTaken(ctx, id); {
		case errors.Is(err, agent.ErrBIOSPasswordUntold): // kept: the service tells the server
			fail(0, err)
		case errors.Is(err, winagent.ErrBIOSBusy): // not kept: the item's next run finds which one the BIOS has
			return fail(75, err)
		case err != nil:
			return fail(1, err)
		}
		return 0
	}
	p, err := a.BIOSPassword(ctx, sub == "new")
	if errors.Is(err, agent.ErrBIOSPasswordPending) {
		return fail(75, err)
	} else if err != nil {
		return fail(1, err)
	}
	return printJSON(struct {
		Current *agentproto.BIOSPassword  `json:"current,omitzero"`
		Pending *agentproto.BIOSPassword  `json:"pending,omitzero"`
		Earlier []agentproto.BIOSPassword `json:"earlier,omitzero"`
	}{p.Current, p.Pending, p.Earlier}, fail)
}

// biosUpdateWait is the longest bios-update fetch takes: its maker's catalog, a file of tens of MB, its unpacking.
const biosUpdateWait = 30 * time.Minute

// biosUpdateCmd is the library's job bios-update's and the scheduled update's (run as SYSTEM; v1.4, parts 33d-1 and
// 33d-2): "mark" marks the computer for its newer BIOS (in its next maintenance window, or with "now" at once);
// "fetch", with a mark, reads the computer's maker's catalog and, when it lists a newer BIOS, downloads its file from
// the maker's host, checks it against the catalog's hash and its Authenticode signature (Windows' check, its maker's)
// and unpacks a Lenovo's package or an HP's SoftPaq, for the service to install at the restart after its notice;
// "status" says what is marked, fetched, installed and the last outcome; "clear" drops the mark and what was fetched.
// Each prints the record as JSON on stdout ({"marked_at", "at", "fetched": {"maker", "current", "newer", "name",
// "version", "released", "importance", "file", "dir", "install", "program", "arguments"}, "fetched_at", "flashed_at",
// "flashed", "outcome", "outcome_at"}). Exit code 0, 1 on an error (a fetch's: the mark kept for the next window), 2 on
// a wrong call; the errors for the payload's log, in English, on stderr.
func biosUpdateCmd(dir, sub string, now bool) int {
	fail := func(code int, err error) int {
		fmt.Fprintln(os.Stderr, "wmanager-agent bios-update:", err)
		return code
	}
	if system, err := winagent.RunningAsSystem(); err != nil || !system {
		return fail(1, errors.New("runs as SYSTEM only (the library's job bios-update, the scheduled update)"))
	}
	a, err := winagent.LoadAgent(dir)
	if err != nil {
		return fail(1, err)
	}
	a.ReadComputer, a.Unpack = winagent.ReadComputer, winagent.UnpackCabinet
	a.CheckSigned, a.RunUnpack, a.LockBIOSUpdate = winagent.CheckSigned, winagent.RunUnpack, winagent.BIOSUpdateLock
	var rec agent.BIOSUpdateRecord
	switch sub {
	case "mark":
		rec, err = a.MarkBIOSUpdate(now)
	case "fetch":
		ctx, cancel := context.WithTimeout(context.Background(), biosUpdateWait)
		defer cancel()
		rec, err = a.FetchMarkedBIOSUpdate(ctx)
	case "clear":
		err = a.ClearBIOSUpdate()
		rec = a.BIOSUpdateStatus()
	default:
		rec = a.BIOSUpdateStatus()
	}
	if err != nil {
		printJSON(rec, fail)
		return fail(1, err)
	}
	return printJSON(rec, fail)
}

// printJSON prints the command's JSON on stdout.
func printJSON(v any, fail func(int, error) int) int {
	out, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return fail(1, err)
	}
	os.Stdout.Write(append(out, '\n'))
	return 0
}

// isolationOff lifts the computer's isolation, for an administrator at it: the way out when the server can't (gone,
// or not to be trusted) (decided 2026-11-30).
func isolationOff(c *console.Console) int {
	if !elevated(c) {
		return 1
	}
	return liftIsolation(c, false)
}

// liftIsolation lifts the isolation, saying what it did (quiet: nothing when there was none). A record that isn't
// an administrator's is told, and not read.
func liftIsolation(c *console.Console, quiet bool) int {
	if _, err := winagent.Isolated(); errors.Is(err, winagent.ErrRecordNotTrusted) {
		c.Say("err.generic", err.Error())
	}
	r, err := winagent.LiftIsolation()
	if err != nil {
		c.Say("isolation.notlifted", err.Error())
		return 1
	}
	switch r {
	case winagent.Lifted:
		c.Say("isolation.lifted")
	case winagent.Defaults:
		c.Say("isolation.defaults")
	default:
		if !quiet {
			c.Say("isolation.none")
		}
	}
	return 0
}

// readTag reads the installer's tag from the program's held file: nil for an untagged one (the release's exe as
// it is), an error for a tag that isn't one of wmanager's.
func readTag(self *os.File) (*agentproto.Tag, error) {
	fi, err := self.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > 256<<20 {
		return nil, errors.New("the program's file is too large")
	}
	pe := make([]byte, fi.Size())
	if _, err := self.ReadAt(pe, 0); err != nil {
		return nil, err
	}
	return enroll.ReadTag(pe)
}

var procGetConsoleProcessList = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList")

// pauseIfOwnConsole waits for Enter when the console is this program's own (started by a double click): its
// window would close before the last words could be read.
func pauseIfOwnConsole(c *console.Console) {
	// Not when its input or output isn't the console: the payload runs `verify` with both redirected (and a console
	// of its own, which CreateNoWindow gives it), and reads its output whole
	var mode uint32
	if windows.GetConsoleMode(windows.Stdin, &mode) != nil || windows.GetConsoleMode(windows.Stdout, &mode) != nil {
		return
	}
	var pids [2]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), 2)
	if n == 1 {
		c.Ask("press.enter")
	}
}
