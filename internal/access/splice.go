package access

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// file is a config file being edited: its lines, and its YAML tree, which the edits change. Each
// edit records the lines it touches; render writes those entries anew from the tree, in their
// own style, and keeps every other line.
type file struct {
	lines    []string
	crlf     bool
	finalNL  bool
	root     *yaml.Node // the document's mapping
	indent   int
	patches  []*patch
	sequence int
	// pruned are mappings to remove if the edits leave them empty.
	pruned [][]string
	// ends are where entries are added to block mappings, and their column.
	ends map[*yaml.Node][2]int
}

// patch replaces the lines [start, end) by the rendering of an entry, or deletes them.
type patch struct {
	start, end int
	seq        int
	// key, in the mapping m, is the entry written there, at col; nil for a deletion. Its value
	// is read from m when the patch is applied, after every edit.
	m, key *yaml.Node
	col    int
	// orig is the text of the lines replaced: comments are kept only when they come from it.
	orig string
	// text, for a patch without key, are lines put in place of [start, end).
	text []string
}

// step is one mapping entry on the way to an edited one.
type step struct {
	m        *yaml.Node // the mapping
	key, val *yaml.Node // nil when the mapping does not have the key
}

func newFile(data []byte) (*file, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("the config does not parse: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || doc.Content[0].Style&yaml.FlowStyle != 0 {
		return nil, errors.New("the config is not a block mapping")
	}
	text := string(data)
	if crlf := strings.Count(text, "\r\n"); crlf > 0 && crlf != strings.Count(text, "\n") {
		return nil, errors.New("the config mixes CRLF and LF line ends; make them one kind first")
	}
	f := &file{root: doc.Content[0], indent: 2, ends: map[*yaml.Node][2]int{}, crlf: strings.Contains(text, "\r\n"), finalNL: strings.HasSuffix(text, "\n")}
	text = strings.TrimSuffix(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	f.lines = strings.Split(text, "\n")
	// The indentation of the file: how far the first nested block mapping steps in.
	for i := 0; i+1 < len(f.root.Content); i += 2 {
		k, v := f.root.Content[i], f.root.Content[i+1]
		if v.Kind == yaml.MappingNode && v.Style&yaml.FlowStyle == 0 && len(v.Content) > 0 && v.Content[0].Column > k.Column {
			f.indent = v.Content[0].Column - k.Column
			break
		}
	}
	return f, nil
}

// walk follows path from the root and returns the entries on the way, as far as they exist.
func (f *file) walk(path []string) ([]step, error) {
	var steps []step
	m := f.root
	for i, k := range path {
		if m.Kind == yaml.AliasNode || m.Anchor != "" {
			return nil, fmt.Errorf("%s uses a YAML anchor or alias; edit it by hand", strings.Join(path[:i], "."))
		}
		if m.Kind != yaml.MappingNode {
			return steps, nil
		}
		st := step{m: m}
		for j := 0; j+1 < len(m.Content); j += 2 {
			if m.Content[j].Value == "<<" {
				return nil, fmt.Errorf("%s uses a YAML merge key; edit it by hand", strings.Join(path[:i], "."))
			}
			if m.Content[j].Value == k {
				st.key, st.val = m.Content[j], m.Content[j+1]
			}
		}
		steps = append(steps, st)
		if st.key == nil {
			return steps, nil
		}
		m = st.val
	}
	return steps, nil
}

// lookup returns the value at path, nil when it is not there.
func (f *file) lookup(path []string) *yaml.Node {
	steps, err := f.walk(path)
	if err != nil || len(steps) != len(path) {
		return nil
	}
	return steps[len(path)-1].val
}

// nest wraps v in block mappings for the keys of path, innermost last.
func nest(path []string, v *yaml.Node) *yaml.Node {
	for i := len(path) - 1; i >= 0; i-- {
		v = mapping(false, path[i], v)
	}
	return v
}

// set makes the value at path v, creating the mappings on the way.
func (f *file) set(path []string, v *yaml.Node) error {
	steps, err := f.walk(path)
	if err != nil {
		return err
	}
	n := len(steps)
	last := steps[n-1]
	switch {
	case n == len(path) && last.key != nil:
		// The entry exists: its value is replaced, once its lines are found from the old one.
		if err := f.touch(steps, n-1, false); err != nil {
			return err
		}
		replaceValue(last, v)
		return nil
	case last.m.Kind == yaml.MappingNode && last.key == nil:
		// The key is missing from an existing mapping: an entry is added.
		val := nest(path[n:], v)
		key := scalar(path[n-1])
		last.m.Content = append(last.m.Content, key, val)
		steps[n-1].key, steps[n-1].val = key, val
		return f.touch(steps, n-1, true)
	default:
		return fmt.Errorf("%s is not a mapping", strings.Join(path[:n], "."))
	}
}

// replaceValue puts v in place of the value of an entry, with the old value's line comment.
func replaceValue(st step, v *yaml.Node) {
	for j := 0; j+1 < len(st.m.Content); j += 2 {
		if st.m.Content[j] == st.key {
			if old := st.m.Content[j+1]; old.LineComment != "" && v.LineComment == "" {
				v.LineComment = old.LineComment
			}
			st.m.Content[j+1] = v
		}
	}
}

// value returns the value of key in m; nil when m no longer has it.
func value(m, key *yaml.Node) *yaml.Node {
	for j := 0; j+1 < len(m.Content); j += 2 {
		if m.Content[j] == key {
			return m.Content[j+1]
		}
	}
	return nil
}

// del removes the entry at path; a missing one is not an error.
func (f *file) del(path []string) error {
	steps, err := f.walk(path)
	if err != nil {
		return err
	}
	if len(steps) != len(path) || steps[len(path)-1].key == nil {
		return nil
	}
	i := len(path) - 1
	st := steps[i]
	if flow := firstFlow(steps); flow <= i {
		// Inside a flow collection: the block entry that holds it is written anew.
		removeKey(st.m, st.key)
		return f.touch(steps, i, false)
	}
	p, err := f.span(st.key, st.val)
	if err != nil {
		return err
	}
	// The comment lines just above the entry are its own.
	heads := strings.Count(st.key.HeadComment, "\n") + 1
	for heads > 0 && st.key.HeadComment != "" && p.start > 0 && isCommentAt(f.lines[p.start-1], p.col) {
		p.start--
		heads--
	}
	_, _, _ = f.endOf(st.m) // where an entry is added, before the mapping loses this one
	removeKey(st.m, st.key)
	f.add(p)
	return nil
}

// delPrune removes the entry at path, and marks the mappings on the way to be removed by prune
// if the edits leave them empty.
func (f *file) delPrune(path []string) error {
	if err := f.del(path); err != nil {
		return err
	}
	for i := len(path) - 1; i > 0; i-- {
		f.pruned = append(f.pruned, slices.Clone(path[:i]))
	}
	return nil
}

// prune removes the marked mappings that are empty, deepest first.
func (f *file) prune() error {
	slices.SortStableFunc(f.pruned, func(a, b []string) int { return len(b) - len(a) })
	for _, path := range f.pruned {
		if v := f.lookup(path); v != nil && v.Kind == yaml.MappingNode && len(v.Content) == 0 {
			if err := f.del(path); err != nil {
				return err
			}
		}
	}
	return nil
}

func removeKey(m, key *yaml.Node) {
	for j := 0; j+1 < len(m.Content); j += 2 {
		if m.Content[j] == key {
			m.Content = slices.Delete(m.Content, j, j+2)
			return
		}
	}
}

// firstFlow returns the index of the first step whose mapping is in flow style; len(steps) for
// none.
func firstFlow(steps []step) int {
	for i, st := range steps {
		if st.m.Style&yaml.FlowStyle != 0 {
			return i
		}
	}
	return len(steps)
}

// touch records that the entry of steps[i] changed: added (in a block mapping, after its last
// entry) or replaced. An entry inside a flow collection, or a new one, is written with the block
// entry that holds it.
func (f *file) touch(steps []step, i int, added bool) error {
	if flow := firstFlow(steps); flow <= i {
		if flow == 0 {
			return errors.New("the config's root mapping is in flow style")
		}
		i, added = flow-1, false
	}
	for j := range i {
		if steps[j].key.Line == 0 {
			// An ancestor is new: its own insertion writes this entry.
			return nil
		}
	}
	st := steps[i]
	if added {
		at, col, err := f.endOf(st.m)
		if err != nil {
			return err
		}
		f.add(&patch{start: at, end: at, m: st.m, key: st.key, col: col})
		return nil
	}
	p, err := f.span(st.key, st.val)
	if err != nil {
		return err
	}
	p.m, p.key = st.m, st.key
	f.add(p)
	return nil
}

func (f *file) add(p *patch) {
	f.sequence++
	p.seq = f.sequence
	for _, q := range f.patches {
		if q.key != nil && q.start == p.start && q.end == p.end && q.end > q.start {
			// The same entry again: the last tree is written once.
			return
		}
	}
	p.orig = strings.Join(f.lines[p.start:p.end], "\n")
	f.patches = append(f.patches, p)
}

// endOf returns the line after the last original entry of a block mapping, where an entry is
// added, and the column of its keys. It is found once, before an entry is removed from m.
func (f *file) endOf(m *yaml.Node) (int, int, error) {
	if e, ok := f.ends[m]; ok {
		return e[0], e[1], nil
	}
	at, col, err := f.findEnd(m)
	if err == nil {
		f.ends[m] = [2]int{at, col}
	}
	return at, col, err
}

func (f *file) findEnd(m *yaml.Node) (int, int, error) {
	var lastKey, lastVal *yaml.Node
	col := -1
	for j := 0; j+1 < len(m.Content); j += 2 {
		if k := m.Content[j]; k.Line > 0 {
			lastKey, lastVal = k, m.Content[j+1]
			if col < 0 {
				col = k.Column - 1
			}
		}
	}
	if lastKey == nil {
		return 0, 0, errors.New("cannot add to an empty mapping")
	}
	p, err := f.span(lastKey, lastVal)
	if err != nil {
		return 0, 0, err
	}
	return p.end, col, nil
}

// span returns the lines of a block mapping entry: its key's line and the lines after it that
// are indented more (or, for a block sequence, items at the key's indentation), without the
// blank lines and comments of lesser indentation at its end.
func (f *file) span(key, val *yaml.Node) (*patch, error) {
	start, col := key.Line-1, key.Column-1
	if start < 0 || start >= len(f.lines) || col >= len(f.lines[start]) {
		return nil, errors.New("cannot place an entry in the file")
	}
	compactSeq := val.Kind == yaml.SequenceNode && val.Style&yaml.FlowStyle == 0
	end := start + 1
	for i := start + 1; i < len(f.lines); i++ {
		l := f.lines[i]
		t := strings.TrimSpace(l)
		ind := len(l) - len(strings.TrimLeft(l, " "))
		switch {
		case t == "":
			continue
		case strings.HasPrefix(t, "#"):
			if ind > col {
				end = i + 1
			}
			continue
		case ind > col, compactSeq && ind == col && (t == "-" || strings.HasPrefix(t, "- ")):
			end = i + 1
			continue
		}
		break
	}
	return &patch{start: start, end: end, col: col}, nil
}

func isCommentAt(l string, col int) bool {
	t := strings.TrimLeft(l, " ")
	return strings.HasPrefix(t, "#") && len(l)-len(t) == col
}

// render applies the patches to the lines.
func (f *file) render() ([]byte, error) {
	ps := slices.Clone(f.patches)
	// Drop a patch inside another one, which writes its entry anew from the tree anyway.
	ps = slices.DeleteFunc(ps, func(p *patch) bool {
		for _, q := range ps {
			if q == p || q.end == q.start {
				continue
			}
			if p.end == p.start {
				// An entry added at an edge of q is not inside it.
				if q.start < p.start && p.start < q.end {
					return true
				}
				continue
			}
			if q.start <= p.start && p.end <= q.end && (q.end-q.start > p.end-p.start || q.seq > p.seq) {
				return true
			}
		}
		return false
	})
	slices.SortFunc(ps, func(a, b *patch) int {
		switch {
		case a.start != b.start:
			return b.start - a.start
		case a.end-a.start != b.end-b.start:
			return (b.end - b.start) - (a.end - a.start)
		default:
			return b.seq - a.seq
		}
	})
	for i := 1; i < len(ps); i++ {
		if ps[i].end > ps[i-1].start && ps[i-1].end > ps[i-1].start {
			return nil, errors.New("two edits overlap in the file")
		}
	}
	lines := slices.Clone(f.lines)
	for _, p := range ps {
		text := p.text
		if p.key != nil && value(p.m, p.key) != nil {
			var err error
			if text, err = f.entry(p); err != nil {
				return nil, err
			}
		}
		lines = slices.Replace(lines, p.start, p.end, text...)
	}
	nl := "\n"
	if f.crlf {
		nl = "\r\n"
	}
	out := strings.Join(lines, nl)
	if f.finalNL {
		out += nl
	}
	return []byte(out), nil
}

// entry writes an entry at its column, keeping only the comments of the lines it replaces.
func (f *file) entry(p *patch) ([]string, error) {
	key := *p.key
	key.HeadComment, key.FootComment = "", ""
	val := value(p.m, p.key)
	keepComments(val, p.orig)
	if !strings.Contains(p.orig, strings.TrimSpace(key.LineComment)) {
		key.LineComment = ""
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(f.indent)
	if err := enc.Encode(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{&key, val}}); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	pad := strings.Repeat(" ", p.col)
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = pad + l
		}
	}
	return lines, nil
}

// keepComments clears the comments of a tree that are not in orig, so that a comment the parser
// tied to this entry but that sits outside its lines is not written twice.
func keepComments(n *yaml.Node, orig string) {
	if n == nil {
		return
	}
	for _, c := range []*string{&n.HeadComment, &n.LineComment, &n.FootComment} {
		for line := range strings.SplitSeq(*c, "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.Contains(orig, t) {
				*c = ""
				break
			}
		}
	}
	for _, ch := range n.Content {
		keepComments(ch, orig)
	}
}
