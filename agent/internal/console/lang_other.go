//go:build !windows

package console

import "os"

// systemLanguage is the locale's language (LC_ALL, LC_MESSAGES, LANG).
func systemLanguage() string {
	for _, v := range []string{os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG")} {
		if v != "" {
			return v
		}
	}
	return ""
}
