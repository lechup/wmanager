package web

import (
	"archive/zip"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
)

// The export of a person's statistics of use (v1.5, part 44c-4c; docs/server.md, "Statistics of the computers'
// use"; decided 2026-12-31): the period their page shows, as it shows it, a ZIP of CSV files (UTF-8 with its mark,
// a value a spreadsheet would take for a formula quoted, csvWrite); its reading an activity.export entry in the
// company's audit log, as the page's view is one, in the transaction that reads the days. Who may see the page may
// export it, the same checks first.

// personStatisticsExport is GET /c/{company}/statistics/export/{employee}?from&to&computer (not HEAD: an entry with
// nothing given).
func (s *Server) personStatisticsExport(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if r.Method == http.MethodHead {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	p, scope, ok := s.personStatistics(w, r, ses)
	if !ok {
		return
	}
	v, err := activity.Export(r.Context(), s.Store, ses.AccountID, p.Company.ID, p.Employee, scope, p.Period)
	if errors.Is(err, activity.ErrNoDays) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.sendStatistics(w, v, p)
}

// sendStatistics writes a person's period's export: its ZIP of CSV files.
func (s *Server) sendStatistics(w http.ResponseWriter, v activity.Viewed, p PersonStatisticsPage) {
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="statistics-`+p.Employee[:8]+"-"+p.Period.From+"-"+p.Period.To+`.zip"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	z := zip.NewWriter(w)
	for _, f := range statisticsFiles(v, p) {
		out, err := z.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: s.Auth.Now().UTC()})
		if err != nil {
			return
		}
		if _, err := out.Write(csvWrite(f.rows)); err != nil {
			return
		}
	}
	z.Close()
}

// statisticsFile is a CSV file of an export: its name and rows, the first its header.
type statisticsFile struct {
	name string
	rows [][]string
}

// statisticsFiles are a person's period's CSV files, as the page shows it (p): the person and the period; each day by
// computer (the times in seconds); the period's active time by the hour; the period's sums, each list's most first,
// its others last (its row "others").
func statisticsFiles(v activity.Viewed, p PersonStatisticsPage) []statisticsFile {
	sec := func(ms int64) string { return strconv.FormatInt((ms+500)/1000, 10) }
	n := func(i int64) string { return strconv.FormatInt(i, 10) }
	computer := ""
	if i := slices.IndexFunc(p.Computers, func(pc computers.Computer) bool { return pc.ID == p.Period.Computer }); i >= 0 {
		computer = p.Computers[i].Name
	}
	person := statisticsFile{"person.csv", [][]string{{"name", "employee_id", "from", "to", "computer_id", "computer"},
		{v.Name, v.EmployeeID, p.Period.From, p.Period.To, p.Period.Computer, computer}}}
	days := statisticsFile{"days.csv", [][]string{{"date", "computer_id", "computer", "active_seconds", "not_gathered_seconds"}}}
	for _, d := range v.Days {
		days.rows = append(days.rows, []string{d.Date, d.Computer, d.ComputerName, sec(d.ActiveMs), sec(d.NotGatheredMs)})
	}
	t := v.Totals
	hours := statisticsFile{"hours.csv", [][]string{{"hour", "active_seconds"}}}
	for h, ms := range t.HoursMs {
		hours.rows = append(hours.rows, []string{strconv.Itoa(h), sec(ms)})
	}
	programs := statisticsFile{"programs.csv", [][]string{{"row", "program", "name", "kind", "app", "seconds"}}}
	for _, x := range t.Programs {
		programs.rows = append(programs.rows, []string{"listed", x.Program, x.Name, x.Kind, x.App, sec(x.Ms)})
	}
	if t.OtherProgramsMs > 0 {
		programs.rows = append(programs.rows, []string{"others", "", "", "", "", sec(t.OtherProgramsMs)})
	}
	titles := statisticsFile{"titles.csv", [][]string{{"row", "browser", "title", "seconds"}}}
	for _, x := range t.Titles {
		titles.rows = append(titles.rows, []string{"listed", x.Browser, x.Title, sec(x.Ms)})
	}
	if t.OtherTitlesMs > 0 {
		titles.rows = append(titles.rows, []string{"others", "", "", sec(t.OtherTitlesMs)})
	}
	started := statisticsFile{"started.csv", [][]string{{"row", "program", "windows", "count"}}}
	for _, x := range t.Started {
		started.rows = append(started.rows, []string{"listed", x.Program, strconv.FormatBool(x.Windows), n(x.Count)})
	}
	if t.OtherStarted > 0 {
		started.rows = append(started.rows, []string{"others", "", "", n(t.OtherStarted)})
	}
	prints := statisticsFile{"prints.csv", [][]string{{"row", "printer", "jobs", "pages"}}}
	for _, x := range t.Prints {
		prints.rows = append(prints.rows, []string{"listed", x.Printer, n(x.Jobs), n(x.Pages)})
	}
	if t.OtherPrints.Jobs > 0 || t.OtherPrints.Pages > 0 {
		prints.rows = append(prints.rows, []string{"others", "", n(t.OtherPrints.Jobs), n(t.OtherPrints.Pages)})
	}
	network := statisticsFile{"network.csv", [][]string{{"row", "program", "sent_bytes", "received_bytes"}}}
	for _, x := range t.Network {
		network.rows = append(network.rows, []string{"listed", x.Program, n(x.SentBytes), n(x.RecvBytes)})
	}
	if t.OtherNetwork.SentBytes > 0 || t.OtherNetwork.RecvBytes > 0 {
		network.rows = append(network.rows, []string{"others", "", n(t.OtherNetwork.SentBytes), n(t.OtherNetwork.RecvBytes)})
	}
	return []statisticsFile{person, days, hours, programs, titles, started, prints, network}
}
