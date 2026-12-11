package access

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/vsem-azamat/mcp-gate/internal/config"
)

// maxFlowLine is the longest line a new list or mapping is written on in flow style; a longer
// one is written in block style.
const maxFlowLine = 100

// Render returns the config file data with the edits from orig to cur applied. Only the entries
// edited are written anew, each in the style it had; every other line stays as it was. The
// result is read back and must hold cur, or Render fails.
func Render(data []byte, orig, cur *State) ([]byte, error) {
	f, err := newFile(data)
	if err != nil {
		return nil, err
	}
	for _, b := range slices.Sorted(maps.Keys(cur.Bundles)) {
		if added := appended(orig.Bundles[b], cur.Bundles[b]); len(added) > 0 {
			if err := f.appendItems([]string{"remote", "bundles", b, "servers"}, added); err != nil {
				return nil, err
			}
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
		if err := f.user(name, orig.Users[name], cur.Users[name]); err != nil {
			return nil, err
		}
	}
	if err := f.prune(); err != nil {
		return nil, err
	}
	out, err := f.render()
	if err != nil {
		return nil, err
	}
	back, err := ReadState(out)
	if err != nil {
		return nil, fmt.Errorf("the edited file does not read back: %w", err)
	}
	if err := sameEdits(back, cur); err != nil {
		return nil, fmt.Errorf("the edited file does not read back as edited: %w", err)
	}
	users := slices.Collect(maps.Keys(orig.Users))
	users = append(users, slices.Collect(maps.Keys(cur.Users))...)
	if err := sameElsewhere(data, out, users); err != nil {
		return nil, fmt.Errorf("the edited file does not read back as edited: %w", err)
	}
	return out, nil
}

// sameElsewhere checks that two config files hold the same outside the users and their policies.
func sameElsewhere(a, b []byte, users []string) error {
	var va, vb map[string]any
	if err := yaml.Unmarshal(a, &va); err != nil {
		return err
	}
	if err := yaml.Unmarshal(b, &vb); err != nil {
		return err
	}
	for _, v := range []map[string]any{va, vb} {
		if p, ok := v["policies"].(map[string]any); ok {
			for _, u := range users {
				delete(p, u)
			}
			if len(p) == 0 {
				delete(v, "policies")
			}
		} else if v["policies"] == nil {
			delete(v, "policies")
		}
		if r, ok := v["remote"].(map[string]any); ok {
			delete(r, "users")
			if bundles, ok := r["bundles"].(map[string]any); ok {
				for _, b := range bundles {
					if b, ok := b.(map[string]any); ok {
						delete(b, "servers")
					}
				}
			}
		}
	}
	if !reflect.DeepEqual(va, vb) {
		return errors.New("something besides the users, their policies and the servers of bundles changed")
	}
	return nil
}

// sameEdits compares the bundles and users of two States.
func sameEdits(a, b *State) error {
	if len(a.Bundles) != len(b.Bundles) {
		return errors.New("the bundles differ")
	}
	for name, servers := range a.Bundles {
		if !slices.Equal(servers, b.Bundles[name]) {
			return fmt.Errorf("the servers of the bundle %s differ", name)
		}
	}
	if !slices.Equal(a.UserNames(), b.UserNames()) {
		return errors.New("the users differ")
	}
	for name, ua := range a.Users {
		ub := b.Users[name]
		if ua.Email != ub.Email || !slices.Equal(ua.Access, ub.Access) || len(ua.Tools) != len(ub.Tools) {
			return fmt.Errorf("the user %s differs", name)
		}
		for srv, fa := range ua.Tools {
			if !fa.Equal(ub.Tools[srv]) {
				return fmt.Errorf("the tools of %s on %s differ", name, srv)
			}
		}
	}
	return nil
}

// appendItems adds items at the end of the list at path. A block list gets one new line per
// item after its last item, so that the lines and comments of the others stay; a flow list is
// written anew.
func (f *file) appendItems(path []string, items []string) error {
	seq := f.lookup(path)
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) == 0 {
		return fmt.Errorf("%s is not a list; edit it by hand", strings.Join(path, "."))
	}
	if seq.Style&yaml.FlowStyle != 0 {
		names := make([]string, 0, len(seq.Content)+len(items))
		for _, n := range seq.Content {
			names = append(names, n.Value)
		}
		return f.set(path, list(append(names, escapeAll(items)...), true))
	}
	last := seq.Content[len(seq.Content)-1]
	at, col := last.Line-1, last.Column-1
	if last.Kind != yaml.ScalarNode || at < 0 || at >= len(f.lines) || col > len(f.lines[at]) ||
		strings.TrimSpace(f.lines[at][:col]) != "-" {
		return fmt.Errorf("%s does not end in a plain item; edit it by hand", strings.Join(path, "."))
	}
	prefix := f.lines[at][:col]
	text := make([]string, 0, len(items))
	for _, it := range items {
		v, err := yaml.Marshal(escape(it))
		if err != nil {
			return err
		}
		text = append(text, prefix+strings.TrimSuffix(string(v), "\n"))
	}
	f.add(&patch{start: at + 1, end: at + 1, text: text})
	return nil
}

// user applies the edits of one user.
func (f *file) user(name string, o, c *User) error {
	if c == nil {
		if err := f.del([]string{"remote", "users", name}); err != nil {
			return err
		}
		if f.lookup([]string{"policies", name}) != nil {
			return f.delPrune([]string{"policies", name})
		}
		return nil
	}
	if o == nil {
		m := mapping2(false, "email", scalar(escape(c.Email)), "access", list(c.Access, true))
		if v := f.lookup([]string{"remote", "users"}); v != nil && v.Kind == yaml.MappingNode && len(v.Content) >= 2 &&
			v.Content[1].Style&yaml.FlowStyle != 0 {
			m.Style = yaml.FlowStyle // as the other users are written
		}
		if err := f.set([]string{"remote", "users", name}, m); err != nil {
			return err
		}
		o = &User{}
	} else {
		if o.Email != c.Email {
			if err := f.set([]string{"remote", "users", name, "email"}, scalar(escape(c.Email))); err != nil {
				return err
			}
		}
		if !slices.Equal(o.Access, c.Access) {
			path := []string{"remote", "users", name, "access"}
			flow := true
			if old := f.lookup(path); old != nil {
				flow = old.Style&yaml.FlowStyle != 0 || len(old.Content) == 0
			}
			if err := f.set(path, list(c.Access, flow)); err != nil {
				return err
			}
		}
	}
	servers := map[string]bool{}
	for srv := range o.Tools {
		servers[srv] = true
	}
	for srv := range c.Tools {
		servers[srv] = true
	}
	for _, srv := range slices.Sorted(maps.Keys(servers)) {
		if o.Tools[srv].Equal(c.Tools[srv]) {
			continue
		}
		path := []string{"policies", name, "servers", srv, "tools"}
		if c.Tools[srv] == nil {
			if err := f.delPrune(path); err != nil {
				return err
			}
			continue
		}
		old := f.lookup(path)
		if err := f.set(path, filterNode(c.Tools[srv], old)); err != nil {
			return err
		}
	}
	return nil
}

// filterNode is the node of a tool filter, in the style of the one it replaces.
func filterNode(tf *ToolFilter, old *yaml.Node) *yaml.Node {
	if tf.None {
		return scalar(config.PolicyNone)
	}
	key, names := "allow", tf.Allow
	if tf.Allow == nil {
		key, names = "deny", tf.Deny
	}
	flow := len(strings.Join(names, ", ")) < maxFlowLine-40
	var listFlow *bool
	if old != nil && old.Kind == yaml.MappingNode {
		flow = old.Style&yaml.FlowStyle != 0
		for i := 0; i+1 < len(old.Content); i += 2 {
			if old.Content[i].Value == key {
				lf := old.Content[i+1].Style&yaml.FlowStyle != 0
				listFlow = &lf
			}
		}
	}
	lf := flow
	if listFlow != nil {
		lf = *listFlow
	}
	m := mapping(flow, key, list(escapeAll(names), lf || flow))
	return m
}

func escapeAll(list []string) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = escape(v)
	}
	return out
}

func scalar(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
}

func list(items []string, flow bool) *yaml.Node {
	n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	if flow {
		n.Style = yaml.FlowStyle
	}
	for _, it := range items {
		n.Content = append(n.Content, scalar(it))
	}
	return n
}

// mapping makes a mapping of one key and its value.
func mapping(flow bool, key string, val *yaml.Node) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{scalar(key), val}}
	if flow {
		n.Style = yaml.FlowStyle
	}
	return n
}

// mapping2 makes a mapping of two keys and their values.
func mapping2(flow bool, k1 string, v1 *yaml.Node, k2 string, v2 *yaml.Node) *yaml.Node {
	n := mapping(flow, k1, v1)
	n.Content = append(n.Content, scalar(k2), v2)
	return n
}
