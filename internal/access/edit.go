package access

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/vsem-azamat/mcp-gate/internal/config"
)

// Editor edits a State. Orig is the State the file had when it was read; access lists are
// rewritten from it, so that undoing an edit gives the list back as it was.
type Editor struct {
	Orig *State
	Cur  *State
}

// NewEditor starts editing orig.
func NewEditor(orig *State) *Editor {
	return &Editor{Orig: orig, Cur: orig.Clone()}
}

// Dirty reports whether anything was edited.
func (e *Editor) Dirty() bool { return len(Changes(e.Orig, e.Cur)) > 0 }

// ErrLocked is returned for an edit of a user whose access or tool policies name a ${VAR}.
var ErrLocked = errors.New("this user's access or tool policy names a ${VAR}, whose value is not known here; edit it by hand")

// editable returns the user, or why it cannot be edited.
func (e *Editor) editable(user string) (*User, error) {
	u := e.Cur.Users[user]
	switch {
	case u == nil:
		return nil, fmt.Errorf("no user %s", user)
	case u.Locked:
		return nil, ErrLocked
	}
	return u, nil
}

// ErrLastServer is returned when a user would be left reaching no server.
var ErrLastServer = errors.New("a user needs at least one server; remove the user instead")

// SetReach makes a user reach a server of a bundle, or not. The user's access is rewritten from
// the list it had when the file was read: its bundles whose servers are all reached stay, its
// servers that are reached or in no bundle stay, in their order, and the reached servers they
// do not cover are added by name, sorted.
func (e *Editor) SetReach(user, server string, on bool) error {
	u, err := e.editable(user)
	if err != nil {
		return err
	}
	if e.Cur.Reaches(user, server) == on {
		return nil
	}
	want := map[string]bool{}
	for _, srv := range e.Cur.BundleServers() {
		if e.Cur.Reaches(user, srv) {
			want[srv] = true
		}
	}
	want[server] = on
	var base []string
	if o := e.Orig.Users[user]; o != nil {
		base = o.Access
	}
	inBundle := map[string]bool{}
	for _, srv := range e.Cur.BundleServers() {
		inBundle[srv] = true
	}
	var access []string
	covered := map[string]bool{}
	for _, a := range base {
		if servers, isBundle := e.Cur.Bundles[a]; isBundle {
			all := len(servers) > 0
			for _, srv := range servers {
				all = all && want[srv]
			}
			if all {
				access = append(access, a)
				for _, srv := range servers {
					covered[srv] = true
				}
			}
			continue
		}
		if want[a] || !inBundle[a] {
			access = append(access, a)
			covered[a] = true
		}
	}
	var added []string
	for srv, ok := range want {
		if ok && !covered[srv] {
			added = append(added, srv)
		}
	}
	sort.Strings(added)
	access = append(access, added...)
	reaches := false
	for _, a := range access {
		reaches = reaches || inBundle[a] || len(e.Cur.Bundles[a]) > 0
	}
	if !reaches {
		return ErrLastServer
	}
	u.Access = access
	return nil
}

// Tools returns a user's tool policy on a server; nil lets every tool through.
func (e *Editor) Tools(user, server string) *ToolFilter {
	if u := e.Cur.Users[user]; u != nil {
		return u.Tools[server]
	}
	return nil
}

// SetAllowed makes a user's tool policy on a server an allow list of names, in the order given;
// with no names it is None, since an empty allow list is not a policy the config takes.
func (e *Editor) SetAllowed(user, server string, names []string) error {
	u, err := e.editable(user)
	if err != nil {
		return err
	}
	var allow []string
	for _, n := range names {
		if !slices.Contains(allow, n) {
			allow = append(allow, n)
		}
	}
	if len(allow) == 0 {
		u.Tools[server] = &ToolFilter{None: true}
		return nil
	}
	u.Tools[server] = &ToolFilter{Allow: allow}
	return nil
}

// ToggleTool ticks or unticks one tool of a user on a server, among the listed tools. The policy
// becomes an allow list of the tools it lets through: the listed ones, and the names an allow
// list held that the server does not list now.
func (e *Editor) ToggleTool(user, server, tool string, listed []string) error {
	if _, err := e.editable(user); err != nil {
		return err
	}
	f := e.Tools(user, server)
	var names []string
	if f != nil && f.Allow != nil {
		for _, n := range f.Allow {
			if !slices.Contains(listed, n) {
				names = append(names, n)
			}
		}
	}
	for _, n := range listed {
		if f.Lets(n) {
			names = append(names, n)
		}
	}
	if slices.Contains(names, tool) {
		names = slices.DeleteFunc(names, func(n string) bool { return n == tool })
	} else {
		names = append(names, tool)
	}
	return e.SetAllowed(user, server, sortedLike(names, f))
}

// sortedLike orders names: those an allow list held first, in its order, then the rest sorted.
func sortedLike(names []string, f *ToolFilter) []string {
	var head, rest []string
	for _, n := range names {
		if f != nil && slices.Contains(f.Allow, n) {
			continue
		}
		rest = append(rest, n)
	}
	if f != nil {
		for _, n := range f.Allow {
			if slices.Contains(names, n) {
				head = append(head, n)
			}
		}
	}
	sort.Strings(rest)
	return append(head, rest...)
}

// ClearTools removes a user's tool policy on a server, so that every tool, also those the server
// adds later, is let through.
func (e *Editor) ClearTools(user, server string) error {
	u, err := e.editable(user)
	if err != nil {
		return err
	}
	delete(u.Tools, server)
	return nil
}

// AddUser adds a user that reaches nothing yet. The name and address are checked as config
// validation checks them.
func (e *Editor) AddUser(name, email string) error {
	switch {
	case !config.TokenNameRE.MatchString(name):
		return errors.New("a user name is lower-case letters, digits, '.', '_' and '-', starts with a letter or digit and is at most 63 characters")
	case e.Cur.Users[name] != nil:
		return fmt.Errorf("the user %s exists", name)
	case e.Orig.Users[name] != nil:
		return fmt.Errorf("the user %s was removed since the last save; save first, then add it again", name)
	case e.Cur.Tokens[name]:
		return fmt.Errorf("%s is the name of a token; a user needs another name", name)
	}
	if err := config.CheckRemoteEmail(email); err != nil {
		return fmt.Errorf("the address %w", err)
	}
	for other, u := range e.Cur.Users {
		if strings.EqualFold(u.Email, email) {
			return fmt.Errorf("the address is the user %s's", other)
		}
	}
	e.Cur.Users[name] = &User{Email: email, Tools: map[string]*ToolFilter{}, Other: map[string]bool{}}
	return nil
}

// RemoveUser removes a user and its policy.
func (e *Editor) RemoveUser(name string) {
	delete(e.Cur.Users, name)
}

// Incomplete returns the users that reach no server, which cannot be saved.
func (e *Editor) Incomplete() []string {
	var out []string
	for _, name := range e.Cur.UserNames() {
		if len(e.Cur.Users[name].Access) == 0 {
			out = append(out, name)
		}
	}
	return out
}
