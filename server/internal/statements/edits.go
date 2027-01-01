package statements

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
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
	ErrNoAction    = errors.New("statements: no such action in the next state")
	// ErrNoMaintenance is a window asked of a draft without maintenance: not every computer's agent takes it yet
	ErrNoMaintenance = errors.New("statements: the next state has no maintenance windows yet")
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
	for _, a := range d.Actions {
		for _, g := range slices.Concat(a.Groups, a.Targets) { // (the wake action's targets too)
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
// the default groups, the actions' groups (the wake action's targets too), its own version, its maintenance window
// and the statistics' groups left out. The new name may be the old one in another case.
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
	for i := range d.Actions {
		d.Actions[i].Groups = rename(d.Actions[i].Groups)
		if d.Actions[i].Targets != nil { // (the wake action's only)
			d.Actions[i].Targets = rename(d.Actions[i].Targets)
		}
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
	if d.Maintenance != nil {
		for _, g := range slices.Collect(maps.Keys(d.Maintenance.Windows)) {
			if strings.EqualFold(g, from) {
				w := d.Maintenance.Windows[g]
				delete(d.Maintenance.Windows, g)
				d.Maintenance.Windows[to] = w
			}
		}
	}
	if d.Activity != nil { // a group left out stays so
		a := *d.Activity
		a.LeftOut = rename(a.LeftOut)
		d.Activity = &a
	}
	return nil
}

// RemoveGroup removes a group: its files, and its name from the computers, the people, the default groups, the
// groups' versions, the maintenance windows and the statistics' groups left out.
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
	// An action approved in advance keeps its other groups (the wake action its other targets too); one left without
	// any goes, with its script
	for _, a := range slices.Clone(d.Actions) {
		if left, targets := drop(a.Groups), drop(a.Targets); len(left) > 0 && (a.Targets == nil || len(targets) > 0) {
			i := slices.IndexFunc(d.Actions, func(x verify.Action) bool { return x.Name == a.Name })
			d.Actions[i].Groups = left
			if a.Targets != nil {
				d.Actions[i].Targets = targets
			}
		} else if err := RemoveAction(d, a.Name); err != nil {
			return err
		}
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
	if d.Maintenance != nil {
		for g := range d.Maintenance.Windows {
			if strings.EqualFold(g, name) {
				delete(d.Maintenance.Windows, g)
			}
		}
	}
	if d.Activity != nil { // a group made again with the name isn't left out
		a := *d.Activity
		a.LeftOut = drop(a.LeftOut)
		d.Activity = &a
	}
	return nil
}

// SetWindow sets a group's maintenance window, or with none (zero) removes it: a group the draft names, in a draft
// with maintenance (ErrNoMaintenance without: its computers' agents don't all take it yet).
func SetWindow(d *verify.StateDraft, group string, w *verify.Window) error {
	group = strings.TrimSpace(group)
	if d.Maintenance == nil {
		return ErrNoMaintenance
	}
	if w != nil && !hasGroup(d, group) { // a window left by a group gone may still be removed
		return fmt.Errorf("%w: %q", ErrNoGroup, group)
	}
	m := *d.Maintenance
	m.Windows = maps.Clone(m.Windows)
	if m.Windows == nil {
		m.Windows = map[string]verify.Window{}
	}
	for g := range m.Windows {
		if strings.EqualFold(g, group) {
			delete(m.Windows, g)
		}
	}
	if w != nil {
		m.Windows[group] = *w
	}
	d.Maintenance = &m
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
			// A person's units narrow with it (wmanager-sign shows them)
			for i := range d.People {
				d.People[i].Computers = slices.DeleteFunc(slices.Clone(d.People[i].Computers), func(c string) bool { return c == id })
			}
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

// --- a group's scripts

// Folders are the folders of a group whose .ps1 files the payload runs, and how: scripts once per content, jobs on
// their schedule, logon scripts at each sign-in, startup scripts at each start, event scripts on their events.
var Folders = []string{"scripts", "jobs/hourly", "jobs/daily", "jobs/weekly", "logon", "startup", "events"}

// ScriptFile is a file of a group as the scripts' editor shows it.
type ScriptFile struct {
	Path   string // the state's path
	Folder string // one of Folders, "" for a file the payload doesn't run (a payload file)
	Name   string // its file name
}

// GroupFiles is a group's files: those the payload runs (.ps1 directly in one of Folders, regardless of case), then
// the others, each sorted by path.
func GroupFiles(d verify.StateDraft, group string) []ScriptFile {
	var run, other []ScriptFile
	for _, p := range slices.Sorted(maps.Keys(d.Files)) {
		g, rest, ok := groupPath(p)
		if !ok || !strings.EqualFold(g, group) {
			continue
		}
		f := ScriptFile{Path: p, Name: rest[strings.LastIndexByte(rest, '/')+1:]}
		if folder, name, ok := cutFolder(rest); ok && strings.HasSuffix(strings.ToLower(name), ".ps1") && !strings.Contains(name, "/") {
			f.Folder = folder
			run = append(run, f)
			continue
		}
		other = append(other, f)
	}
	return append(run, other...)
}

// cutFolder splits a group's path into the folder of Folders it is in (regardless of case) and the rest.
func cutFolder(rest string) (string, string, bool) {
	for _, f := range Folders {
		if len(rest) > len(f)+1 && strings.EqualFold(rest[:len(f)+1], f+"/") {
			return f, rest[len(f)+1:], true
		}
	}
	return "", "", false
}

// FolderOf is the folder of Folders a script of a group is in (a .ps1 directly in it), "" for none.
func FolderOf(path string) string {
	_, rest, ok := groupPath(path)
	if !ok {
		return ""
	}
	if folder, name, ok := cutFolder(rest); ok && !strings.Contains(name, "/") && strings.HasSuffix(strings.ToLower(name), ".ps1") {
		return folder
	}
	return ""
}

// ScriptPath is the state's path of a script of a group in a folder of Folders, the group's case kept.
func ScriptPath(d verify.StateDraft, group, folder, name string) (string, error) {
	g, ok := findGroup(d, group)
	if !ok {
		return "", ErrNoGroup
	}
	if !slices.Contains(Folders, folder) {
		return "", ErrNoFolder
	}
	return "groups/" + g.Name + "/" + folder + "/" + name, nil
}

// Errors of the scripts' edits.
var (
	ErrNoFolder   = errors.New("statements: not a folder whose scripts run")
	ErrNotInState = errors.New("statements: no such file in the next state")
	ErrFileThere  = errors.New("statements: a file of that path exists (regardless of case)")
)

// SetFile names a file of a group by its content's hash: a new one when create is set (refused when one of the
// path exists, regardless of case), else one that exists.
func SetFile(d *verify.StateDraft, group, path, hash string, create bool) error {
	if !InGroup(path, group) {
		return ErrNotInState
	}
	if d.Files == nil {
		d.Files = map[string]string{}
	}
	there := ""
	for p := range d.Files {
		if strings.EqualFold(p, path) {
			there = p
		}
	}
	switch {
	case create && there != "":
		return ErrFileThere
	case !create && there == "":
		return ErrNotInState
	case there != "":
		path = there // the case it has
	}
	d.Files[path] = hash
	return nil
}

// InGroup says whether a path is one of the group's files (groups/<group>/..., regardless of case).
func InGroup(path, group string) bool {
	g, _, ok := groupPath(path)
	return ok && strings.EqualFold(g, group)
}

// ErrLastFile is the last file of a group the draft names only by its files: removing it would remove the group.
var ErrLastFile = errors.New("statements: the group's last file")

// RemoveFile takes a file of a group out of the draft, but for the one that is all the draft names the group by.
func RemoveFile(d *verify.StateDraft, group, path string) error {
	if _, ok := d.Files[path]; !ok || !InGroup(path, group) {
		return ErrNotInState
	}
	h := d.Files[path]
	delete(d.Files, path)
	if !hasGroup(d, group) {
		d.Files[path] = h
		return ErrLastFile
	}
	return nil
}

// --- the library

// ErrNoRoom is a group's folder whose scripts' numbers reach 99: one more would sort before the rest.
var ErrNoRoom = errors.New("statements: the folder's scripts' numbers reach 99")

// LibraryPath is where a group's copy of a library item goes: a script, sign-in
// or startup script with the next number of tens in its folder (10-, 20-, ...: they run in name order), a job in its
// schedule's folder (every, or the item's own), an event script by its name.
func LibraryPath(d verify.StateDraft, group, kind, every, name, folder string) (string, error) {
	g, ok := findGroup(d, group)
	if !ok {
		return "", ErrNoGroup
	}
	switch kind {
	case "job":
		if every == "" {
			every = strings.TrimPrefix(folder, "jobs/")
		}
		if every != "hourly" && every != "daily" && every != "weekly" {
			return "", ErrNoFolder
		}
		return "groups/" + g.Name + "/jobs/" + every + "/" + name + ".ps1", nil
	case "event":
		return "groups/" + g.Name + "/events/" + name + ".ps1", nil
	}
	last := 0
	for _, f := range GroupFiles(d, g.Name) {
		if !strings.EqualFold(f.Folder, folder) {
			continue
		}
		digits := 0
		for digits < len(f.Name) && f.Name[digits] >= '0' && f.Name[digits] <= '9' {
			digits++
		}
		if digits > 0 && digits < len(f.Name) && f.Name[digits] == '-' {
			if n, err := strconv.Atoi(f.Name[:digits]); err == nil && n > last {
				last = n
			}
		}
	}
	next := last/10*10 + 10
	if next > 99 {
		return "", ErrNoRoom
	}
	return fmt.Sprintf("groups/%s/%s/%02d-%s.ps1", g.Name, folder, next, name), nil
}

// --- the version and the release

// ErrNoVersion is a group with no version of its own to remove.
var ErrNoVersion = errors.New("statements: the group has no version of its own")

// SetRelease sets the release certificate the computers accept, by the SHA-256 of its DER (hex).
func SetRelease(d *verify.StateDraft, hash string) error {
	hash = strings.ToLower(hash)
	if b, err := hex.DecodeString(hash); err != nil || len(b) != 32 {
		return fmt.Errorf("%w: release: not a SHA-256", verify.ErrStatement)
	}
	d.Release = hash
	return nil
}

// SetVersion sets wmanager's version of every computer without one of its own groups'. A new version has no files
// until FillVersionFiles gives it the release's.
func SetVersion(d *verify.StateDraft, name string) error {
	if err := verify.CheckVersion(name); err != nil {
		return err
	}
	if d.Version.Name != name {
		d.Version.Name, d.Version.Files = name, map[string]string{}
	}
	return nil
}

// FillVersionFiles gives the draft's versions (the company's, the groups') the files of their releases signed with
// the draft's release certificate, as files says them (nil: the server has no such release, and the version has no
// files: its computers take none until a state names them). Stage 6b: the server's releases, checked as the agent
// checks them; wmanager-sign checks them again before it signs.
func FillVersionFiles(d *verify.StateDraft, files func(name, release string) map[string]string) {
	of := func(name string) map[string]string {
		if f := files(name, d.Release); f != nil {
			return maps.Clone(f)
		}
		return map[string]string{}
	}
	d.Version.Files = of(d.Version.Name)
	for g, v := range d.Version.Groups {
		d.Version.Groups[g] = verify.GroupVersion{Name: v.Name, Files: of(v.Name)}
	}
}

// SetGroupVersion gives a group a version of its own, as today's version.psd1 Groups do: a group may be named
// only for it. The group keeps the spelling the draft has, if it names it.
func SetGroupVersion(d *verify.StateDraft, group, name string) error {
	if err := verify.CheckGroupName(group); err != nil {
		return err
	}
	if err := verify.CheckVersion(name); err != nil {
		return err
	}
	if g, ok := findGroup(*d, group); ok {
		group = g.Name
	}
	if d.Version.Groups == nil {
		d.Version.Groups = map[string]verify.GroupVersion{}
	}
	for g, v := range d.Version.Groups {
		if strings.EqualFold(g, group) {
			if v.Name == name {
				return nil
			}
			delete(d.Version.Groups, g)
		}
	}
	d.Version.Groups[group] = verify.GroupVersion{Name: name, Files: map[string]string{}}
	return nil
}

// RemoveGroupVersion takes a group's own version away: its computers take the version of their next group that
// has one, or the company's.
func RemoveGroupVersion(d *verify.StateDraft, group string) error {
	for g := range d.Version.Groups {
		if strings.EqualFold(g, group) {
			delete(d.Version.Groups, g)
			return nil
		}
	}
	return ErrNoVersion
}

// --- the secrets' names

// Errors of the secrets' names.
var (
	ErrSecretTaken = errors.New("statements: a secret of that name is in the state")
	ErrNoSecret    = errors.New("statements: no such secret")
)

// SecretInUse is a secret a package source's password is: it can't be removed while the source names it.
type SecretInUse struct{ Source string }

func (e *SecretInUse) Error() string {
	return "statements: the password of the package source " + e.Source
}

// AddSecret adds a secret's name (its value is typed in wmanager-sign), once regardless of case, as the computers
// take the names.
func AddSecret(d *verify.StateDraft, name string) error {
	if err := verify.CheckSecretName(name); err != nil {
		return err
	}
	if slices.ContainsFunc(d.Secrets, func(s string) bool { return strings.EqualFold(s, name) }) {
		return ErrSecretTaken
	}
	d.Secrets = append(slices.Clone(d.Secrets), name)
	slices.Sort(d.Secrets)
	return nil
}

// RemoveSecret removes a secret's name, regardless of case; not one a package source's password is.
func RemoveSecret(d *verify.StateDraft, name string) error {
	i := slices.IndexFunc(d.Secrets, func(s string) bool { return strings.EqualFold(s, name) })
	if i < 0 {
		return ErrNoSecret
	}
	for _, src := range d.Settings.ChocolateySources {
		if src.PasswordSecret == d.Secrets[i] {
			return &SecretInUse{Source: src.Name}
		}
	}
	name = d.Secrets[i]
	d.Secrets = slices.Delete(slices.Clone(d.Secrets), i, i+1)
	for j := range d.People { // their jobs no longer get it (wmanager-sign shows them)
		d.People[j].Secrets = slices.DeleteFunc(slices.Clone(d.People[j].Secrets), func(s string) bool { return s == name })
	}
	d.Networks = slices.Clone(d.Networks)
	for j := range d.Networks { // nor SNMP there (v1.4)
		d.Networks[j].SNMP = slices.DeleteFunc(slices.Clone(d.Networks[j].SNMP), func(s string) bool { return s == name })
	}
	if len(d.Networks) == 0 {
		d.Networks = nil
	}
	return nil
}

// --- networks (v1.4, part 2d): the company's networks an administrator gave a site, with the work done in each

// ErrNoNetwork is a network the draft doesn't have.
var ErrNoNetwork = errors.New("statements: no such network in the state")

// SetNetwork puts a network in the draft, or changes the one of its id (its name and site as the server has them
// now, the work and SNMP's secrets as the administrator chose); the networks by subnet, then router. The rest is
// checked with the draft (verify: its secrets the draft's, no subnet overlapping another behind its router).
func SetNetwork(d *verify.StateDraft, n verify.Network) error {
	nets := slices.Clone(d.Networks)
	if i := slices.IndexFunc(nets, func(x verify.Network) bool { return x.ID == n.ID }); i >= 0 {
		nets[i] = n
	} else {
		nets = append(nets, n)
	}
	slices.SortFunc(nets, func(a, b verify.Network) int {
		return cmp.Or(strings.Compare(a.Subnet, b.Subnet), strings.Compare(a.GatewayMAC, b.GatewayMAC), strings.Compare(a.ID, b.ID))
	})
	d.Networks = nets
	return nil
}

// RemoveNetwork takes a network out of the draft: no network work there once a state without it is signed.
func RemoveNetwork(d *verify.StateDraft, id string) error {
	i := slices.IndexFunc(d.Networks, func(x verify.Network) bool { return x.ID == id })
	if i < 0 {
		return ErrNoNetwork
	}
	d.Networks = slices.Delete(slices.Clone(d.Networks), i, i+1)
	if len(d.Networks) == 0 {
		d.Networks = nil
	}
	return nil
}

// --- people (4a-5): those who aren't administrators, with the rights the computers check

// Errors of the people.
var (
	ErrNoPerson    = errors.New("statements: no such person")
	ErrPersonTaken = errors.New("statements: a person of that name is in the state")
)

// SetPerson puts a person in the draft: a new one (was ""), or the one named was, renamed or changed. Names are
// told apart regardless of case; the rest is checked with the draft (verify: their keys each once among them all,
// their units and secrets the state's, a right at least), and wmanager-sign asks for each new key's fingerprint.
func SetPerson(d *verify.StateDraft, was string, p verify.Person) error {
	if err := verify.CheckPersonName(p.Name); err != nil {
		return err
	}
	at := -1
	for i, q := range d.People {
		switch {
		case was != "" && q.Name == was:
			at = i
		case strings.EqualFold(q.Name, p.Name):
			return ErrPersonTaken
		}
	}
	if was != "" && at < 0 {
		return ErrNoPerson
	}
	for _, xs := range []*[]string{&p.Groups, &p.Computers, &p.Rights, &p.Secrets} {
		if *xs == nil {
			*xs = []string{}
		}
	}
	if p.Keys == nil {
		p.Keys = []verify.Key{}
	}
	people := slices.Clone(d.People)
	if at < 0 {
		people = append(people, p)
	} else {
		people[at] = p
	}
	slices.SortFunc(people, func(a, b verify.Person) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	d.People = people
	return nil
}

// RemovePerson takes a person out of the draft: the computers no longer take what their keys sign.
func RemovePerson(d *verify.StateDraft, name string) error {
	i := slices.IndexFunc(d.People, func(p verify.Person) bool { return p.Name == name })
	if i < 0 {
		return ErrNoPerson
	}
	d.People = slices.Delete(slices.Clone(d.People), i, i+1)
	return nil
}

// ErrActionBounds is an action whose groups or bounds the state doesn't take (verify.CheckActions says which).
var ErrActionBounds = errors.New("statements: the action's groups or bounds")

// SetAction puts an action approved in advance in the draft (the one of its name replaced), its script the file of
// hash at its path: its groups the draft's, its bounds as the state takes them.
func SetAction(d *verify.StateDraft, a verify.Action, scriptHash string) error {
	known := map[string]bool{}
	for _, g := range Groups(*d) {
		known[strings.ToLower(g.Name)] = true
	}
	for _, g := range a.Groups {
		if !known[strings.ToLower(g)] {
			return ErrNoGroup
		}
	}
	files := maps.Clone(d.Files)
	if files == nil {
		files = map[string]string{}
	}
	files[a.Script] = scriptHash
	actions := slices.Clone(d.Actions)
	if i := slices.IndexFunc(actions, func(x verify.Action) bool { return x.Name == a.Name }); i >= 0 {
		actions[i] = a
	} else {
		actions = append(actions, a)
	}
	if err := verify.CheckActions(&verify.State{Actions: actions, Files: files}); err != nil {
		return fmt.Errorf("%w: %w", ErrActionBounds, err)
	}
	d.Files, d.Actions = files, actions
	return nil
}

// RemoveAction takes an action out of the draft, and its script with it (no other action runs it).
func RemoveAction(d *verify.StateDraft, name string) error {
	i := slices.IndexFunc(d.Actions, func(x verify.Action) bool { return x.Name == name })
	if i < 0 {
		return ErrNoAction
	}
	script := d.Actions[i].Script
	d.Actions = slices.Delete(slices.Clone(d.Actions), i, i+1)
	if !slices.ContainsFunc(d.Actions, func(x verify.Action) bool { return x.Script == script }) {
		files := maps.Clone(d.Files)
		delete(files, script)
		d.Files = files
	}
	return nil
}
