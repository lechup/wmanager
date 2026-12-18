package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The actions approved in advance in the next state (stage 5b, docs/architecture.md "Actions approved in advance"):
// an administrator takes one of the library's, gives it the groups whose computers may run it, its runs an hour and
// its parameters' bounds (within the library's); signed with the state in wmanager-sign, the panel then starts it
// without a key.

// ActionsPage is the next state's actions, and the library's to add.
type ActionsPage struct {
	Company accounts.Company
	Next    statements.Next
	Actions []verify.Action // in the next state
	Other   []verify.Action // in the next state, not of this release's library (removable only)
	Library []ActionChoice  // the library's, each with its bounds and, when in the state, its settings
	Groups  []string        // the next state's
	// Wake is the wake action in the next state (nil: none), or the one offered (WakeOffer: its groups the default
	// ones, 10 runs an hour); WakeTargets how many computers it may wake, WakeWithout those of them without a MAC
	// address, by name (v1.4, part 17b)
	Wake        *verify.Action
	WakeOffer   verify.Action
	WakeTargets int
	WakeWithout []string
	Flash       *Flash
}

// ActionChoice is a library action, with the bounds it allows and what the next state gives it (its own when it
// isn't there yet).
type ActionChoice struct {
	Item   library.Item
	Widest verify.Action // the library's: the widest bounds
	Now    verify.Action // as the next state has it, or the library's
	There  bool
	Params []ParamChoice // each of the library's parameters with what the next state gives it
}

// ParamChoice is a library action's parameter, with the bounds or choices the next state gives it (the library's
// when it gives none).
type ParamChoice struct {
	Widest, Now verify.ActionParam
}

func (s *Server) actionsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showActions(w, r, ses, nil)
}

func (s *Server) showActions(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p := ActionsPage{Company: c, Next: n, Actions: n.Draft.Actions, Flash: f}
	for _, g := range statements.Groups(n.Draft) {
		p.Groups = append(p.Groups, g.Name)
	}
	slices.Sort(p.Groups)
	for _, it := range library.Items() {
		if it.Kind != "action" {
			continue
		}
		widest, err := library.ActionOf(it)
		if err != nil {
			continue
		}
		ch := ActionChoice{Item: it, Widest: widest, Now: widest}
		for _, a := range n.Draft.Actions {
			if a.Name == widest.Name {
				ch.Now, ch.There = a, true
			}
		}
		for _, wp := range widest.Params {
			pc := ParamChoice{Widest: wp, Now: wp}
			for _, np := range ch.Now.Params {
				if np.Name == wp.Name && (np.Min != nil) == (wp.Min != nil) {
					pc.Now = np
				}
			}
			ch.Params = append(ch.Params, pc)
		}
		p.Library = append(p.Library, ch)
	}
	p.WakeOffer = verify.Action{Name: verify.WakeAction, Groups: slices.Clone(n.Draft.Default), Targets: []string{}, PerHour: 10}
	for _, a := range n.Draft.Actions {
		switch {
		case a.Name == verify.WakeAction:
			p.Wake, p.WakeOffer = &a, a
			p.WakeTargets, p.WakeWithout = statements.WakeTargets(n.Draft)
		case !slices.ContainsFunc(p.Library, func(ch ActionChoice) bool { return ch.Widest.Name == a.Name }):
			p.Other = append(p.Other, a)
		}
	}
	s.render(w, r, f.status(), "state_actions", &ses, Page{Data: p})
}

// saveAction puts a library action in the next state with the groups, runs an hour and bounds given: each within
// the library's (a number's bounds inside its own, choices among its own).
func (s *Server) saveAction(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showActions(w, r, ses, f) }
	it, ok := library.Find(r.PostFormValue("name"))
	if !ok || it.Kind != "action" {
		show(&Flash{Key: "editor.noitem", Status: http.StatusBadRequest})
		return
	}
	widest, err := library.ActionOf(it)
	if err != nil {
		show(&Flash{Key: "editor.noitem", Status: http.StatusBadRequest})
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	a := widest
	a.Groups = r.PostForm["groups"]
	if a.Groups == nil {
		a.Groups = []string{}
	}
	bad := &Flash{Key: "actions.bounds", Status: http.StatusBadRequest}
	if a.PerHour, err = strconv.Atoi(r.PostFormValue("per_hour")); err != nil || a.PerHour < 1 || a.PerHour > 60 {
		show(bad)
		return
	}
	a.Params = nil
	for _, wp := range widest.Params {
		p := verify.ActionParam{Name: wp.Name}
		if wp.Min != nil {
			lo, err1 := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("min_"+wp.Name)), 10, 64)
			hi, err2 := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("max_"+wp.Name)), 10, 64)
			if err1 != nil || err2 != nil || lo < *wp.Min || hi > *wp.Max || lo > hi {
				show(bad)
				return
			}
			p.Min, p.Max = &lo, &hi
		} else {
			for _, c := range wp.Choices { // in the library's order
				if slices.Contains(r.PostForm["choice_"+wp.Name], c) {
					p.Choices = append(p.Choices, c)
				}
			}
			if len(p.Choices) == 0 {
				show(bad)
				return
			}
		}
		a.Params = append(a.Params, p)
	}
	if a.Params == nil {
		a.Params = []verify.ActionParam{}
	}
	if len(a.Groups) == 0 {
		show(&Flash{Key: "actions.nogroups", Status: http.StatusBadRequest})
		return
	}
	h := sha256.Sum256(it.Text)
	s.editNext(w, r, ses, "/state/actions", show, func(d *verify.StateDraft) error {
		return statements.SetAction(d, a, hex.EncodeToString(h[:]))
	}, it.Text)
}

// saveWake puts the wake action in the next state (v1.4, part 17b): the groups whose computers may send it, those
// whose computers it may wake, its runs an hour on a sender; once every computer of the company takes networks (an
// older agent refuses the state).
func (s *Server) saveWake(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showActions(w, r, ses, f) }
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	groups, targets := r.PostForm["groups"], r.PostForm["targets"]
	perHour, err := strconv.Atoi(r.PostFormValue("per_hour"))
	if err != nil || perHour < 1 || perHour > 60 {
		show(&Flash{Key: "actions.bounds", Status: http.StatusBadRequest})
		return
	}
	if len(groups) == 0 || len(targets) == 0 {
		show(&Flash{Key: "actions.wake.nogroups", Status: http.StatusBadRequest})
		return
	}
	next, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	if next.OldNetworks > 0 {
		show(&Flash{Key: "actions.wake.old", Args: []any{next.OldNetworks, next.Computers}, Status: http.StatusConflict})
		return
	}
	s.editNext(w, r, ses, "/state/actions", show, func(d *verify.StateDraft) error {
		return statements.SetWake(d, groups, targets, perHour)
	})
}

// takeMACs takes the computers' MAC addresses from their newest inventories into the next state (v1.4, part 17b): an
// edit that changes nothing else, as any edit takes them.
func (s *Server) takeMACs(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.editNext(w, r, ses, "/state", func(f *Flash) { s.showState(w, r, ses, StatePage{Error: f.Key, ErrorText: f.Text}) },
		func(*verify.StateDraft) error { return nil })
}

func (s *Server) removeAction(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	show := func(f *Flash) { s.showActions(w, r, ses, f) }
	name := r.PostFormValue("name")
	s.editNext(w, r, ses, "/state/actions", show, func(d *verify.StateDraft) error {
		return statements.RemoveAction(d, name)
	})
}
