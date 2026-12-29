package web

import (
	"slices"
	"testing"

	"github.com/lechup/wmanager/verify"
)

// A job's groups are those of the state as wmanager-sign turns them into computers (verify.State.ViewOf): the default
// groups and each computer's own, regardless of case; offered a spelling each. A group no computer is in has none.
func TestJobGroupsAsTheStateHasThem(t *testing.T) {
	st := &verify.State{Default: []string{"all"}, Computers: []verify.Computer{
		{ID: "o1", Name: "OFFICE-01", Groups: []string{"Finance"}},
		{ID: "o2", Name: "OFFICE-02", Groups: []string{"finance"}},
		{ID: "o3", Name: "OFFICE-03", Groups: []string{"office"}}}}
	if got := jobGroups(st); !slices.Equal(got, []string{"all", "Finance", "office"}) {
		t.Errorf("the groups offered: %v", got)
	}
	views := jobViews(st)
	names := func(cs []verify.Computer) []string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Name)
		}
		return out
	}
	for _, c := range []struct {
		ids, groups, want []string
	}{
		{nil, []string{"finance"}, []string{"OFFICE-01", "OFFICE-02"}},
		{nil, []string{"FINANCE"}, []string{"OFFICE-01", "OFFICE-02"}},
		{nil, []string{"all"}, []string{"OFFICE-01", "OFFICE-02", "OFFICE-03"}},
		{nil, []string{"Office"}, []string{"OFFICE-03"}},
		{[]string{"o3"}, []string{"finance"}, []string{"OFFICE-01", "OFFICE-02", "OFFICE-03"}},
		{nil, []string{"lab"}, nil},
	} {
		if got := names(jobComputers(st, views, c.ids, c.groups)); !slices.Equal(got, c.want) {
			t.Errorf("%v %v: %v, want %v", c.ids, c.groups, got, c.want)
		}
	}
}
