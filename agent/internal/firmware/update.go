package firmware

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The BIOS a catalog lists, fetched for the job bios-update (v1.4, part 33d-1; docs/v1.4.md "Drivers and BIOS"): the
// agent downloads its file from the maker's host (its address checked as the catalog was read), checks it against the
// catalog's hash and its Authenticode signature (Windows' check, its signer the maker), and unpacks a Lenovo's package
// and an HP's SoftPaq, whose silent install runs a file inside it. This package says what the file is kept as, who
// signs it and how it is unpacked; the downloading, the checks and the running are the agent's.

// MaxFile is the largest BIOS file the agent downloads: the makers' are tens of MB (2026).
const MaxFile = 512 << 20

// FileSigners is the names a maker's BIOS file may be signed by, as Windows gives its signer's certificate's subject
// name and organization (trial 43: Dell Technologies', HP Inc.'s and Lenovo's, each timestamped).
func FileSigners(maker string) []string {
	switch maker {
	case Dell:
		return []string{"Dell Technologies Inc.", "Dell Inc."}
	case HP:
		return []string{"HP Inc."}
	case Lenovo:
		return []string{"Lenovo"}
	}
	return nil
}

// fileName is a file's name as the makers give theirs: letters, digits, dots, dashes and underscores, ending in .exe.
var fileName = regexp.MustCompile(`(?i)^[A-Za-z0-9][A-Za-z0-9._-]*\.exe$`)

// FileName is the name an update's file is kept under: its address's last part, an .exe of the makers' kind of name
// (none other is run).
func FileName(u Update) (string, error) {
	name := u.URL[strings.LastIndex(u.URL, "/")+1:]
	if !fileName.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("firmware: the update's file %q isn't a maker's program", name)
	}
	return name, nil
}

// MaxCommand is the longest install or extract command taken from a catalog: the makers' are a few dozen characters,
// and one passes, with the BIOS update's record, on a command line Windows holds to 32,767.
const MaxCommand = 1 << 10

// ErrUnpack is a Lenovo package's command that unpacks it not as Lenovo writes them.
var ErrUnpack = errors.New("firmware: the package's extract command isn't as its maker writes them")

// packagePath is where Lenovo's extract command names the folder it unpacks into.
const packagePath = "%PACKAGEPATH%"

// extractSwitches is what may follow the file's name in a Lenovo's extract command, each once, as its packages write it
// (`/VERYSILENT /DIR=%PACKAGEPATH% /EXTRACT="YES"`), with Inno Setup's switches that only quiet it: compared without
// quotes and case, in ASCII only. Its list and descriptors are protected by HTTPS only, not a signature as Dell's and
// HP's cabinets: no other switch (another folder, a log, settings read from a file) and no other folder is taken, and
// the switches are given as written here (`/EXTRACT="YES"` quoted as Lenovo's), not as the descriptor wrote them.
var extractSwitches = []string{"/VERYSILENT", "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/EXTRACT=YES",
	"/DIR=" + packagePath}

// UnpackArgs is the command line, after the file's own name, that unpacks a maker's file into dir (a path without
// spaces, quotes or "%": the agent's folder's); ok false for a Dell's, which runs as it is downloaded. A Lenovo's is
// its package's extract command, its first word the file's name and the rest extractSwitches with /DIR and /EXTRACT,
// /DIR made dir (Lenovo's own tools put the folder for %PACKAGEPATH%); an HP's SoftPaq's is its own switches (silent,
// extract only, the folder).
func UnpackArgs(maker string, u Update, file, dir string) (args string, ok bool, err error) {
	if dir == "" || strings.ContainsAny(dir, "\"% \t\r\n") {
		return "", false, fmt.Errorf("firmware: the folder %q can't be named on a command line as it is", dir)
	}
	switch maker {
	case Dell:
		return "", false, nil
	case HP:
		return "/s /e /f " + dir, true, nil
	case Lenovo:
		if len(u.Extract) > MaxCommand || !ascii(u.Extract) { // upper case would make another letter one of a switch's (ſ an S)
			return "", false, ErrUnpack
		}
		words := strings.Fields(u.Extract)
		if len(words) == 0 || !strings.EqualFold(strings.Trim(words[0], `"`), file) {
			return "", false, ErrUnpack
		}
		seen := map[string]bool{}
		args := make([]string, 0, len(words)-1)
		for _, w := range words[1:] {
			s := strings.ToUpper(strings.ReplaceAll(w, `"`, ""))
			if !slices.Contains(extractSwitches, s) || seen[s] {
				return "", false, ErrUnpack
			}
			seen[s] = true
			switch s {
			case "/DIR=" + packagePath:
				s = "/DIR=" + dir
			case "/EXTRACT=YES":
				s = `/EXTRACT="YES"`
			}
			args = append(args, s)
		}
		if !seen["/DIR="+packagePath] || !seen["/EXTRACT=YES"] {
			return "", false, ErrUnpack
		}
		return strings.Join(args, " "), true, nil
	}
	return "", false, fmt.Errorf("firmware: no BIOS file of the maker %q", maker)
}

// Unpacked is whether a maker's file that unpacked its package ended with a code saying it did: 0, and HP's SoftPaqs'
// 1168 (ERROR_NOT_FOUND, which they end with whenever they only extract: seen 2026-12-20 with sp175875, a failing one
// ending with another).
func Unpacked(maker string, code int) bool {
	return code == 0 || maker == HP && code == 1168
}

// installArgs is what an install's arguments may hold, its folder's places left out.
var installArgs = regexp.MustCompile(`^[A-Za-z0-9 /=".,_\-\x{2013}]*$`)

// ascii is whether s holds ASCII only, besides the en dash some makers' lines have, which has no other case: so that
// upper case changes no length and no letter into another (ı into I, ſ into S).
func ascii(s string) bool {
	for _, r := range s {
		if r >= 0x80 && r != '\u2013' {
			return false
		}
	}
	return true
}

// Install is the program an update's silent install runs, a file inside its unpacked package (its first word, quoted
// or not, Lenovo's after %PACKAGEPATH%\: a relative path without "..", ending in .exe), and its arguments, Lenovo's
// %PACKAGEPATH% the package's folder dir: switches and values of letters, digits and " /=.,_-–" (ASCII but the en
// dash), a path only after %PACKAGEPATH%\ (no "..", drive or other folder), nothing a shell or another variable would
// read.
func Install(install, dir string) (program, args string, err error) {
	install = strings.TrimSpace(install)
	if len(install) > MaxCommand {
		return "", "", fmt.Errorf("firmware: the install %.70q… is longer than %d bytes", install, MaxCommand)
	}
	if !ascii(install) {
		return "", "", fmt.Errorf("firmware: the install %q gives its program more than switches", install)
	}
	if rest, ok := strings.CutPrefix(install, `"`); ok {
		if program, args, ok = strings.Cut(rest, `"`); !ok {
			program = ""
		}
	} else {
		program, args, _ = strings.Cut(install, " ")
	}
	if len(program) >= len(packagePath) && strings.EqualFold(program[:len(packagePath)], packagePath) {
		program = strings.TrimLeft(program[len(packagePath):], `\/`)
	}
	program = strings.ReplaceAll(program, "/", `\`)
	if !fileName.MatchString(program[strings.LastIndex(program, `\`)+1:]) || strings.Contains(program, "..") ||
		strings.HasPrefix(program, `\`) || strings.ContainsAny(program, ":*?<>|%\"") {
		return "", "", fmt.Errorf("firmware: the install %q runs no program of its package", install)
	}
	if strings.ContainsAny(dir, "\"% \t\r\n") {
		return "", "", fmt.Errorf("firmware: the folder %q can't be named on a command line as it is", dir)
	}
	// The folder's places marked, what is left must be plain switches and values
	marked := strings.ToUpper(strings.TrimSpace(args))
	marked = strings.ReplaceAll(strings.ReplaceAll(marked, packagePath+`\`, "\x00"), packagePath, "\x00")
	if !installArgs.MatchString(strings.ReplaceAll(marked, "\x00", "")) || strings.Contains(marked, "..") {
		return "", "", fmt.Errorf("firmware: the install %q gives its program more than switches", install)
	}
	var out strings.Builder // each place once, walking on past it: whatever the text, it ends
	rest := strings.TrimSpace(args)
	for {
		i := strings.Index(strings.ToUpper(rest), packagePath)
		if i < 0 {
			break
		}
		out.WriteString(rest[:i])
		out.WriteString(dir)
		rest = rest[i+len(packagePath):]
	}
	out.WriteString(rest)
	return program, out.String(), nil
}

// InstallArgs is what an update's install is run with (v1.4, part 33d-2): its catalog's arguments without the maker's
// switch that restarts the computer by itself (HP's and Lenovo's -r: the agent restarts it, after the window's
// notice), and a Dell's update's own switches, which its catalog doesn't give: silent (/s, not /r) and its log in dir.
// The makers' switches as their tools' help gives them; to be tried on each maker's computer (stage 8).
func InstallArgs(maker, args, dir string) string {
	if maker == Dell {
		return "/s /l=" + dir + `\dup.log`
	}
	var kept []string
	for _, w := range strings.Fields(args) {
		switch strings.ToLower(strings.TrimLeft(w, "-/\u2013")) {
		case "r", "reboot", "restart":
			continue
		}
		kept = append(kept, w)
	}
	return strings.Join(kept, " ")
}
