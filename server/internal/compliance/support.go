package compliance

import (
	_ "embed"
	"encoding/json/v2"
	"strconv"
	"strings"
	"time"
)

// Windows' support (v1.2, requirement 14): each build's end of updates by edition, as Microsoft's release information
// gives it (windows.json, checked on its "checked" date; it ships with the release and is updated with it).

//go:embed windows.json
var windowsJSON []byte

// Support is the table of Windows' builds.
type Support struct {
	Checked  string  `json:"checked"`
	Source   string  `json:"source"`
	ESUUntil string  `json:"esu_until"` // Windows 10's extended security updates, for a company that has them
	Builds   []Build `json:"builds"`
}

// Build is a build's ends of updates by edition ("" none of that edition): Home and Pro (with Pro Education and Pro
// for Workstations), Enterprise and Education, Enterprise LTSC, IoT Enterprise LTSC.
type Build struct {
	Build      int    `json:"build"`
	Name       string `json:"name"`
	HomePro    string `json:"home_pro"`
	Enterprise string `json:"enterprise"`
	LTSC       string `json:"ltsc"`
	IoTLTSC    string `json:"iot_ltsc"`
	Windows10  bool   `json:"windows10"`
}

// Table is the support table shipped with this release.
var Table = func() Support {
	var s Support
	if err := json.Unmarshal(windowsJSON, &s); err != nil {
		panic("compliance: windows.json: " + err.Error())
	}
	return s
}()

// editionClass is an edition's (Windows' EditionID) column of the table: home_pro, enterprise, ltsc, iot_ltsc, or ""
// for one it doesn't know (a server's).
func editionClass(edition string) string {
	e := strings.ToLower(edition)
	switch {
	case e == "iotenterprises" || e == "iotenterprisesk":
		return "iot_ltsc"
	case strings.HasPrefix(e, "enterprises"):
		return "ltsc"
	case strings.HasPrefix(e, "enterprise") || strings.HasPrefix(e, "education") || strings.HasPrefix(e, "iotenterprise"):
		return "enterprise"
	case strings.HasPrefix(e, "core") || strings.HasPrefix(e, "professional"):
		return "home_pro"
	}
	return ""
}

// Until is when a computer's Windows has updates until: its build ("26100.7171", or "26100") and edition, with
// Windows 10's extended security updates when the company has them. known false: the table doesn't have it (a
// build newer or older, an edition it doesn't know); name is the build's name when the table has the build.
func (sp Support) Until(build, edition string, esu bool) (until time.Time, name string, known bool) {
	major, _, _ := strings.Cut(build, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return time.Time{}, "", false
	}
	for _, b := range sp.Builds {
		if b.Build != n {
			continue
		}
		date := map[string]string{"home_pro": b.HomePro, "enterprise": b.Enterprise, "ltsc": b.LTSC, "iot_ltsc": b.IoTLTSC}[editionClass(edition)]
		t, err := time.Parse(time.DateOnly, date)
		if err != nil {
			return time.Time{}, b.Name, false
		}
		if esu && b.Windows10 && editionClass(edition) != "ltsc" && editionClass(edition) != "iot_ltsc" {
			if e, err := time.Parse(time.DateOnly, sp.ESUUntil); err == nil && e.After(t) {
				t = e
			}
		}
		return t, b.Name, true
	}
	return time.Time{}, "", false
}
