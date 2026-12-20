package firmware

import (
	"errors"
	"fmt"
	"regexp"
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

// ErrUnpack is a Lenovo package's command that unpacks it not as Lenovo writes them.
var ErrUnpack = errors.New("firmware: the package's extract command isn't as its maker writes them")

// packagePath is where Lenovo's extract command names the folder it unpacks into.
const packagePath = "%PACKAGEPATH%"

// extractArgs is what may follow the file's name in a Lenovo's extract command: Inno Setup's switches (letters, digits,
// "/", "=", quotes, dots, dashes, spaces) and the folder's place, nothing a shell or another variable would read.
var extractArgs = regexp.MustCompile(`^[A-Za-z0-9/=". _-]*$`)

// UnpackArgs is the command line, after the file's own name, that unpacks a maker's file into dir (a path without
// spaces, quotes or "%": the agent's folder's); ok false for a Dell's, which runs as it is downloaded. A Lenovo's is
// its package's extract command, its first word the file's name and %PACKAGEPATH% the folder (Lenovo's own tools'
// way); an HP's SoftPaq's is its own switches (silent, extract only, the folder).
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
		cmd := strings.TrimSpace(u.Extract)
		first, rest, _ := strings.Cut(cmd, " ")
		first = strings.Trim(first, `"`)
		if !strings.EqualFold(first, file) || strings.Count(strings.ToUpper(rest), packagePath) != 1 {
			return "", false, ErrUnpack
		}
		i := strings.Index(strings.ToUpper(rest), packagePath)
		if !extractArgs.MatchString(rest[:i]) || !extractArgs.MatchString(rest[i+len(packagePath):]) {
			return "", false, ErrUnpack
		}
		return strings.TrimSpace(rest[:i] + dir + rest[i+len(packagePath):]), true, nil
	}
	return "", false, fmt.Errorf("firmware: no BIOS file of the maker %q", maker)
}

// Unpacked is whether a maker's file that unpacked its package ended with a code saying it did: 0, and HP's SoftPaqs'
// 1168 (ERROR_NOT_FOUND, which they end with whenever they only extract: seen 2026-12-20 with sp175875, a failing one
// ending with another).
func Unpacked(maker string, code int) bool {
	return code == 0 || maker == HP && code == 1168
}

// Install is the program an update's silent install runs, a file inside its unpacked package (its first word, quoted
// or not, Lenovo's after %PACKAGEPATH%\: a relative path without "..", ending in .exe), and its arguments, Lenovo's
// %PACKAGEPATH% the package's folder dir; none that a shell or another variable would read ("%", "&", "|", "<", ">",
// "^", "$", "`", a line's end).
func Install(install, dir string) (program, args string, err error) {
	install = strings.TrimSpace(install)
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
	args = strings.TrimSpace(args)
	for i := strings.Index(strings.ToUpper(args), packagePath); i >= 0; i = strings.Index(strings.ToUpper(args), packagePath) {
		args = args[:i] + dir + args[i+len(packagePath):]
	}
	if strings.ContainsAny(args, "%&|<>^$`\r\n") || strings.ContainsAny(dir, "%\r\n") {
		return "", "", fmt.Errorf("firmware: the install %q gives its program what a shell would read", install)
	}
	return program, args, nil
}
