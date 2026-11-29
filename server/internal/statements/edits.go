package statements

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/lechup/wmanager/verify"
)

// The edits of the next state that the panel's editors make (stage 4a-2, docs/state.md): groups, the default
// groups, the computers and the package lists. Each changes a draft only; EditNext checks and saves it. Groups are
// named regardless of case, as the state and the computers take them; a group's files are those under
// groups/<group>/, its package list groups/<group>/choco-reqs.txt, the common list choco-reqs.txt.

// Errors of the edits.
var (
	ErrNoGroup     = errors.New("statements: no such group")
	ErrGroupTaken  = errors.New("statements: a group of that name exists")
	ErrNotEnrolled = errors.New("statements: no such computer enrolled")
)

// CommonList is the path of the common package list.
const CommonList = "choco-reqs.txt"

// ListPath is the path of a group's package list ("" for the common list).
func ListPath(group string) string {
	if group == "" {
		return CommonList
	}
	return "groups/" + group + "/choco-reqs.txt"
}

// Group is a group as the editor shows it.
type Group struct {
	Name       string // as first written
	Files      int    // under groups/<name>/
	List       string // its package list's path, "" when it has none
	Computers  int    // listed computers naming it
	Default    bool
	DefaultNew bool
}

// Groups is every group the draft names: in a computer's groups, the default groups, the groups' own versions, a
// person's units or a path under groups/, by name regardless of case, sorted.
func Groups(d verify.StateDraft) []Group {
	byKey := map[string]*Group{}
	get := func(name string) *Group {
		k := strings.ToLower(name)
		if g, ok := byKey[k]; ok {
			return g
		}
		g := &Group{Name: name}
		byKey[k] = g
		return g
	}
	for _, g := range d.Default {
		get(g).Default = true
	}
	for _, g := range d.DefaultNew {
		get(g).DefaultNew = true
	}
	for _, c := range d.Computers {
		for _, g := range c.Groups {
			get(g).Computers++
		}
	}
	for g := range d.Version.Groups {
		get(g)
	}
	for _, p := range d.People {
		for _, g := range p.Groups {
			get(g)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(d.Files)) {
		name, rest, ok := groupPath(path)
		if !ok {
			continue
		}
		g := get(name)
		g.Files++
		if strings.EqualFold(rest, "choco-reqs.txt") {
			g.List = path
		}
	}
	out := make([]Group, 0, len(byKey))
	for _, g := range byKey {
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b Group) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

// groupPath splits groups/<group>/<rest>, its first segment regardless of case, as the payload and NTFS take it.
func groupPath(path string) (group, rest string, ok bool) {
	if len(path) < len("groups/") || !strings.EqualFold(path[:len("groups/")], "groups/") {
		return "", "", false
	}
	group, rest, ok = strings.Cut(path[len("groups/"):], "/")
	return group, rest, ok && group != ""
}

// hasGroup says whether the draft names the group, regardless of case.
func hasGroup(d *verify.StateDraft, name string) bool {
	for _, g := range Groups(*d) {
		if strings.EqualFold(g.Name, name) {
			return true
		}
	}
	return false
}

// AddGroup makes a group: its package list, with the hash of its first content (a comment).
func AddGroup(d *verify.StateDraft, name, listHash string) error {
	if err := verify.CheckGroupName(name); err != nil {
		return err
	}
	if hasGroup(d, name) {
		return ErrGroupTaken
	}
	if d.Files == nil {
		d.Files = map[string]string{}
	}
	d.Files[ListPath(name)] = listHash
	return nil
}

// RenameGroup renames a group everywhere the draft names it: its files' paths, the computers' and people's groups,
// the default groups and its own version. The new name may be the old one in another case.
func RenameGroup(d *verify.StateDraft, from, to string) error {
	if err := verify.CheckGroupName(to); err != nil {
		return err
	}
	if !hasGroup(d, from) {
		return ErrNoGroup
	}
	if !strings.EqualFold(from, to) && hasGroup(d, to) {
		return ErrGroupTaken
	}
	rename := func(gs []string) []string {
		out := make([]string, len(gs))
		for i, g := range gs {
			out[i] = g
			if strings.EqualFold(g, from) {
				out[i] = to
			}
		}
		return out
	}
	d.Default, d.DefaultNew = rename(d.Default), rename(d.DefaultNew)
	for i := range d.Computers {
		d.Computers[i].Groups = rename(d.Computers[i].Groups)
	}
	for i := range d.People {
		d.People[i].Groups = rename(d.People[i].Groups)
	}
	files := map[string]string{}
	for p, h := range d.Files {
		if g, rest, ok := groupPath(p); ok && strings.EqualFold(g, from) {
			p = "groups/" + to + "/" + rest
		}
		files[p] = h
	}
	d.Files = files
	for _, g := range slices.Collect(maps.Keys(d.Version.Groups)) {
		if strings.EqualFold(g, from) {
			v := d.Version.Groups[g]
			delete(d.Version.Groups, g)
			d.Version.Groups[to] = v
		}
	}
	return nil
}

// RemoveGroup removes a group: its files, and its name from the computers, the people, the default groups and the
// groups' versions.
func RemoveGroup(d *verify.StateDraft, name string) error {
	name = strings.TrimSpace(name)
	if !hasGroup(d, name) {
		return ErrNoGroup
	}
	drop := func(gs []string) []string {
		return slices.DeleteFunc(slices.Clone(gs), func(g string) bool { return strings.EqualFold(g, name) })
	}
	d.Default, d.DefaultNew = drop(d.Default), drop(d.DefaultNew)
	for i := range d.Computers {
		d.Computers[i].Groups = drop(d.Computers[i].Groups)
	}
	for i := range d.People {
		d.People[i].Groups = drop(d.People[i].Groups)
	}
	for p := range d.Files {
		if g, _, ok := groupPath(p); ok && strings.EqualFold(g, name) {
			delete(d.Files, p)
		}
	}
	for g := range d.Version.Groups {
		if strings.EqualFold(g, name) {
			delete(d.Version.Groups, g)
		}
	}
	return nil
}

// SetDefaults sets the default groups (of every computer listed) and those of a computer not listed yet, each a
// group the draft names, in the order given.
func SetDefaults(d *verify.StateDraft, def, defNew []string) error {
	for _, g := range append(slices.Clone(def), defNew...) {
		if !hasGroup(d, g) {
			return ErrNoGroup
		}
	}
	d.Default, d.DefaultNew = slices.Clone(def), slices.Clone(defNew)
	return nil
}

// SetComputer lists a computer in the draft with its groups (each one the draft names), or, with listed false,
// takes it off (it gets default_new's groups then, as a computer just enrolled). A computer added is named as it
// enrolled.
func SetComputer(d *verify.StateDraft, id, name string, listed bool, groups []string) error {
	at := slices.IndexFunc(d.Computers, func(c verify.Computer) bool { return c.ID == id })
	if !listed {
		if at >= 0 {
			d.Computers = slices.Delete(d.Computers, at, at+1)
		}
		return nil
	}
	for _, g := range groups {
		if !hasGroup(d, g) {
			return ErrNoGroup
		}
	}
	if at < 0 {
		d.Computers = append(d.Computers, verify.Computer{ID: id, Name: name, Groups: slices.Clone(groups)})
		return nil
	}
	d.Computers[at].Groups = slices.Clone(groups)
	return nil
}

// SetList names the package list of a group ("" for the common list) by its content's hash; the path keeps the case
// it has in the draft.
func SetList(d *verify.StateDraft, group, hash string) error {
	path := CommonList
	if p, ok := ListOf(*d, ""); group == "" && ok {
		path = p
	}
	if group != "" {
		g, ok := findGroup(*d, group)
		if !ok {
			return ErrNoGroup
		}
		path = ListPath(g.Name)
		if g.List != "" {
			path = g.List
		}
	}
	if d.Files == nil {
		d.Files = map[string]string{}
	}
	for p := range d.Files { // one list per group, whatever case its path was written in
		if strings.EqualFold(p, path) {
			delete(d.Files, p)
		}
	}
	d.Files[path] = hash
	return nil
}

func findGroup(d verify.StateDraft, name string) (Group, bool) {
	for _, g := range Groups(d) {
		if strings.EqualFold(g.Name, name) {
			return g, true
		}
	}
	return Group{}, false
}

// ListOf is the path of a group's package list in the draft ("" for the common list), and whether it has one.
func ListOf(d verify.StateDraft, group string) (string, bool) {
	if group == "" {
		for p := range d.Files { // regardless of case, as the payload finds it
			if strings.EqualFold(p, CommonList) {
				return p, true
			}
		}
		return CommonList, false
	}
	g, ok := findGroup(d, group)
	return g.List, ok && g.List != ""
}
