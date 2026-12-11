// Package access is the edit layer of mcp-gate access: it reads who may use the remote listener
// from a config file (the users, the servers they reach, their tool policies), edits that, and
// writes the edits back into the file, changing only the entries edited so that comments and
// layout stay. The behaviour is specified in openspec/specs/access-command/spec.md.
//
// The file is read without expanding ${VAR}: the command never needs the gate's secrets. Names
// in the State are as the gate sees them, with $$ read as $.
package access

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/vsem-azamat/mcp-gate/internal/config"
)

// State is what the UI edits: the remote users with their access and tool policies, and what it
// needs to show and check them.
type State struct {
	// Bundles are the servers of each bundle, as written.
	Bundles map[string][]string
	// Disabled are the servers with disabled set.
	Disabled map[string]bool
	// Servers are the servers the config defines.
	Servers map[string]bool
	// Public are the servers with auth.public set, which a bundle cannot hold.
	Public map[string]bool
	// Tokens are the names of the tokens of auth.tokens, admin.tokens and the servers'
	// auth.tokens, which a user name may not take.
	Tokens map[string]bool
	Users  map[string]*User
}

// User is a remote user.
type User struct {
	Email string
	// Access are the bundles and servers of remote.users.<user>.access, in order.
	Access []string
	// Tools are the user's tool policies by server: policies.<user>.servers.<server>.tools; a
	// server without one is not in the map.
	Tools map[string]*ToolFilter
	// Other are the servers of the user's policy that have prompts or resources filters, which
	// the UI leaves as they are.
	Other map[string]bool
	// Locked is set when the user's access or tool policies name a ${VAR}: what it expands to
	// is not known here, so the user's access and policies are edited by hand only.
	Locked bool
}

// ToolFilter is a tool policy: None, or an Allow or Deny list.
type ToolFilter struct {
	None  bool
	Allow []string
	Deny  []string
}

// Lets reports whether the filter lets a tool through; a nil filter lets every tool through.
func (f *ToolFilter) Lets(tool string) bool {
	switch {
	case f == nil:
		return true
	case f.None:
		return false
	case f.Allow != nil:
		return slices.Contains(f.Allow, tool)
	default:
		return !slices.Contains(f.Deny, tool)
	}
}

// Equal reports whether two filters are the same.
func (f *ToolFilter) Equal(g *ToolFilter) bool {
	if f == nil || g == nil {
		return f == g
	}
	return f.None == g.None && (f.Allow == nil) == (g.Allow == nil) && slices.Equal(f.Allow, g.Allow) &&
		(f.Deny == nil) == (g.Deny == nil) && slices.Equal(f.Deny, g.Deny)
}

func (f *ToolFilter) clone() *ToolFilter {
	if f == nil {
		return nil
	}
	return &ToolFilter{None: f.None, Allow: slices.Clone(f.Allow), Deny: slices.Clone(f.Deny)}
}

// String is the filter as the config writes it, for the change summary.
func (f *ToolFilter) String() string {
	switch {
	case f == nil:
		return "every tool"
	case f.None:
		return config.PolicyNone
	case f.Allow != nil:
		return "allow [" + strings.Join(f.Allow, ", ") + "]"
	default:
		return "deny [" + strings.Join(f.Deny, ", ") + "]"
	}
}

// Clone returns a deep copy.
func (s *State) Clone() *State {
	out := &State{Bundles: s.cloneBundles(), Disabled: s.Disabled, Servers: s.Servers, Public: s.Public, Tokens: s.Tokens, Users: map[string]*User{}}
	for name, u := range s.Users {
		c := &User{Email: u.Email, Access: slices.Clone(u.Access), Tools: map[string]*ToolFilter{}, Other: maps.Clone(u.Other), Locked: u.Locked}
		for srv, f := range u.Tools {
			c.Tools[srv] = f.clone()
		}
		out.Users[name] = c
	}
	return out
}

func (s *State) cloneBundles() map[string][]string {
	out := make(map[string][]string, len(s.Bundles))
	for name, servers := range s.Bundles {
		out[name] = slices.Clone(servers)
	}
	return out
}

// UserNames returns the users, sorted.
func (s *State) UserNames() []string {
	return slices.Sorted(maps.Keys(s.Users))
}

// BundleServers returns every server of every bundle, sorted.
func (s *State) BundleServers() []string {
	set := map[string]bool{}
	for _, servers := range s.Bundles {
		servers = slices.DeleteFunc(slices.Clone(servers), hasVar)
		for _, srv := range servers {
			set[srv] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// OutsideServers returns the servers of the config that are in no bundle but that config
// validation takes in one, sorted.
func (s *State) OutsideServers() []string {
	in := map[string]bool{}
	for _, srv := range s.BundleServers() {
		in[srv] = true
	}
	var out []string
	for srv := range s.Servers {
		if !in[srv] && config.BundleServerName(srv) == "" && !s.Public[srv] {
			out = append(out, srv)
		}
	}
	sort.Strings(out)
	return out
}

// Reaches reports whether a user's access names the server or a bundle that holds it.
func (s *State) Reaches(user, server string) bool {
	u := s.Users[user]
	if u == nil {
		return false
	}
	for _, a := range u.Access {
		if a == server || slices.Contains(s.Bundles[a], server) {
			return true
		}
	}
	return false
}

// fileView is the part of a config file the edit layer reads, decoded leniently.
type fileView struct {
	Auth     tokensView             `yaml:"auth"`
	Admin    tokensView             `yaml:"admin"`
	Policies map[string]*policyView `yaml:"policies"`
	Remote   *remoteView            `yaml:"remote"`
	Servers  map[string]*serverView `yaml:"servers"`
}

type tokensView struct {
	Tokens map[string]yaml.Node `yaml:"tokens"`
}

type policyView struct {
	Servers map[string]*serverPolicyView `yaml:"servers"`
}

type serverPolicyView struct {
	Tools     *config.PolicyFilter `yaml:"tools"`
	Prompts   yaml.Node            `yaml:"prompts"`
	Resources yaml.Node            `yaml:"resources"`
}

type remoteView struct {
	Bundles map[string]*struct {
		Servers []string `yaml:"servers"`
	} `yaml:"bundles"`
	Users map[string]*struct {
		Email  string   `yaml:"email"`
		Access []string `yaml:"access"`
	} `yaml:"users"`
}

type serverView struct {
	Disabled bool `yaml:"disabled"`
	Auth     struct {
		Tokens map[string]yaml.Node `yaml:"tokens"`
		Public bool                 `yaml:"public"`
	} `yaml:"auth"`
}

// ErrNoRemote is returned for a config without remote.
var ErrNoRemote = errors.New("the config has no remote block: there are no remote users to manage")

// hasVar reports whether a config string names a ${VAR}, which the gate expands.
func hasVar(s string) bool { return strings.Contains(strings.ReplaceAll(s, "$$", ""), "${") }

func anyVar(list []string) bool { return slices.ContainsFunc(list, hasVar) }

// unescape reads a config string as the gate does for one without variables: $$ is $.
func unescape(s string) string { return strings.ReplaceAll(s, "$$", "$") }

// escape writes a name so that the gate reads it as itself.
func escape(s string) string { return strings.ReplaceAll(s, "$", "$$") }

// ReadState reads the State of a config file.
func ReadState(data []byte) (*State, error) {
	var v fileView
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("the config does not parse: %w", err)
	}
	if v.Remote == nil {
		return nil, ErrNoRemote
	}
	s := &State{Bundles: map[string][]string{}, Disabled: map[string]bool{}, Servers: map[string]bool{}, Public: map[string]bool{}, Tokens: map[string]bool{}, Users: map[string]*User{}}
	for name, b := range v.Remote.Bundles {
		if b != nil {
			s.Bundles[name] = b.Servers
		}
	}
	for name, srv := range v.Servers {
		s.Servers[name] = true
		if srv != nil {
			s.Disabled[name], s.Public[name] = srv.Disabled, srv.Auth.Public
			for t := range srv.Auth.Tokens {
				s.Tokens[t] = true
			}
		}
	}
	for t := range v.Auth.Tokens {
		s.Tokens[t] = true
	}
	for t := range v.Admin.Tokens {
		s.Tokens[t] = true
	}
	for name, u := range v.Remote.Users {
		user := &User{Tools: map[string]*ToolFilter{}, Other: map[string]bool{}}
		if u != nil {
			user.Email, user.Access = unescape(u.Email), slices.Clone(u.Access)
			user.Locked = anyVar(u.Access) || slices.ContainsFunc(u.Access, func(a string) bool { return anyVar(s.Bundles[a]) })
		}
		if p := v.Policies[name]; p != nil {
			for srv, sp := range p.Servers {
				if sp == nil {
					continue
				}
				if f := sp.Tools; f != nil {
					user.Locked = user.Locked || anyVar(f.Allow) || anyVar(f.Deny)
					tf := &ToolFilter{None: f.None}
					if f.Allow != nil {
						tf.Allow = unescapeAll(f.Allow)
					}
					if f.Deny != nil {
						tf.Deny = unescapeAll(f.Deny)
					}
					user.Tools[srv] = tf
				}
				if !sp.Prompts.IsZero() || !sp.Resources.IsZero() {
					user.Other[srv] = true
				}
			}
		}
		s.Users[name] = user
	}
	return s, nil
}

func unescapeAll(list []string) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = unescape(v)
	}
	return out
}

// Change is one line of the summary of the edits: User is the user it is about, or "bundle
// <name>" for a bundle.
type Change struct {
	User, Text string
}

// Changes summarizes what differs from orig to cur, one line per bundle, user and server.
func Changes(orig, cur *State) []Change {
	var out []Change
	for _, name := range slices.Sorted(maps.Keys(cur.Bundles)) {
		for _, srv := range appended(orig.Bundles[name], cur.Bundles[name]) {
			var who []string
			for _, u := range cur.UserNames() {
				if cur.Reaches(u, srv) {
					who = append(who, u)
				}
			}
			out = append(out, Change{"bundle " + name, fmt.Sprintf("add %s, reached by %s", srv, strings.Join(who, ", "))})
		}
	}
	names := map[string]bool{}
	for n := range orig.Users {
		names[n] = true
	}
	for n := range cur.Users {
		names[n] = true
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		o, c := orig.Users[name], cur.Users[name]
		switch {
		case c == nil:
			out = append(out, Change{name, "remove the user and its policy"})
			continue
		case o == nil:
			out = append(out, Change{name, "add the user with the address " + c.Email})
			o = &User{}
		}
		if o.Email != "" && o.Email != c.Email {
			out = append(out, Change{name, "address " + o.Email + " -> " + c.Email})
		}
		if !slices.Equal(o.Access, c.Access) {
			out = append(out, Change{name, fmt.Sprintf("access [%s] -> [%s]", strings.Join(o.Access, ", "), strings.Join(c.Access, ", "))})
		}
		servers := map[string]bool{}
		for srv := range o.Tools {
			servers[srv] = true
		}
		for srv := range c.Tools {
			servers[srv] = true
		}
		keys := slices.Collect(maps.Keys(servers))
		sort.Strings(keys)
		for _, srv := range keys {
			if !o.Tools[srv].Equal(c.Tools[srv]) {
				out = append(out, Change{name, fmt.Sprintf("%s tools: %s -> %s", srv, o.Tools[srv], c.Tools[srv])})
			}
		}
	}
	return out
}

// appended returns the servers cur holds after those of orig; the edits only add servers at the
// end of a bundle, and take out only those they added.
func appended(orig, cur []string) []string {
	if len(cur) <= len(orig) {
		return nil
	}
	return cur[len(orig):]
}
