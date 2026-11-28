package console

import "golang.org/x/sys/windows"

// systemLanguage is Windows' display language for the user (e.g. "pl-PL"), as wmanager's scripts take it.
func systemLanguage() string {
	langs, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	if err != nil || len(langs) == 0 {
		return ""
	}
	return langs[0]
}
