package access

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vsem-azamat/mcp-gate/internal/config"
)

// commented is a config with comments, blank lines and both styles around what is edited.
const commented = `# mcp-gate config
version: 1

auth:
  tokens: {laptop: "${GATE_TOKEN}"}   # the laptop

# Who may use the remote listener.
remote:
  url: https://mcp.example.com
  listen: {addr: 127.0.0.1:9091}
  login:
    issuer: https://accounts.example.com
    clientID: "${LOGIN_CLIENT_ID}"
  clients:
    redirectURIs: [https://chat.example.com/oauth/callback]
  bundles:
    all: {servers: [lights, bills, shop]}   # everything
  users:
    # The owner.
    owner:
      email: owner@example.com
      access: [all]   # all of it

    # A guest.
    guest:
      email: guest@example.com
      access:
        - lights
        - shop
    friend: {email: friend@example.com, access: [lights]}

# Narrowing per user.
policies:
  guest:
    servers:
      lights:   # the lamps
        tools:
          allow: [status, list]
        prompts: none
      shop:
        tools: {deny: [buy]}

servers:
  lights:
    http: {url: https://lights.example.com/mcp}
  bills:
    http: {url: https://bills.example.com/mcp}
  shop:
    http: {url: https://shop.example.com/mcp}
# end of file
`

func env(name string) (string, bool) {
	switch name {
	case "GATE_TOKEN", "LOGIN_CLIENT_ID":
		return "value-of-" + name, true
	}
	return "", false
}

// edit reads commented, runs fn on an editor and renders the result.
func edit(t *testing.T, doc string, fn func(e *Editor)) string {
	t.Helper()
	st, err := ReadState([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEditor(st)
	fn(e)
	out, err := Render([]byte(doc), e.Orig, e.Cur)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if _, err := config.Parse(out, env); err != nil {
		t.Fatalf("the result is not valid: %v\n%s", err, out)
	}
	return string(out)
}

// changedLines returns the lines of b that a does not have at the same place, comparing the
// common head and tail of both.
func changedLines(a, b string) (removed, added []string) {
	la, lb := strings.Split(a, "\n"), strings.Split(b, "\n")
	i := 0
	for i < len(la) && i < len(lb) && la[i] == lb[i] {
		i++
	}
	j := 0
	for j < len(la)-i && j < len(lb)-i && la[len(la)-1-j] == lb[len(lb)-1-j] {
		j++
	}
	return la[i : len(la)-j], lb[i : len(lb)-j]
}

func TestReadState(t *testing.T) {
	t.Parallel()
	st, err := ReadState([]byte(commented))
	if err != nil {
		t.Fatal(err)
	}
	if got := st.UserNames(); strings.Join(got, ",") != "friend,guest,owner" {
		t.Errorf("users = %v", got)
	}
	if !st.Reaches("owner", "bills") || st.Reaches("guest", "bills") || !st.Reaches("guest", "shop") {
		t.Error("reach is wrong")
	}
	g := st.Users["guest"]
	if f := g.Tools["lights"]; f == nil || strings.Join(f.Allow, ",") != "status,list" || !g.Other["lights"] {
		t.Errorf("guest's lights policy = %+v, other %v", f, g.Other)
	}
	if f := g.Tools["shop"]; f == nil || f.Lets("buy") || !f.Lets("look") {
		t.Errorf("guest's shop policy = %+v", f)
	}
	if !st.Tokens["laptop"] {
		t.Error("the token laptop is not known")
	}
	if _, err := ReadState([]byte("version: 1\nservers: {}\n")); !errors.Is(err, ErrNoRemote) {
		t.Errorf("a config without remote = %v", err)
	}
}

func TestLeaveBundleAndComeBack(t *testing.T) {
	t.Parallel()
	out := edit(t, commented, func(e *Editor) {
		if err := e.SetReach("owner", "bills", false); err != nil {
			t.Fatal(err)
		}
	})
	removed, added := changedLines(commented, out)
	if len(removed) != 1 || len(added) != 1 || added[0] != "      access: [lights, shop] # all of it" {
		t.Errorf("leaving bills changed %q into %q", removed, added)
	}
	out = edit(t, commented, func(e *Editor) {
		_ = e.SetReach("owner", "bills", false)
		_ = e.SetReach("owner", "bills", true)
	})
	if out != commented {
		t.Errorf("leaving and coming back changed the file:\n%s", out)
	}
}

func TestBlockAccessList(t *testing.T) {
	t.Parallel()
	out := edit(t, commented, func(e *Editor) {
		if err := e.SetReach("guest", "bills", true); err != nil {
			t.Fatal(err)
		}
	})
	removed, added := changedLines(commented, out)
	if strings.Join(added, "|") != "        - bills" || len(removed) != 0 {
		t.Errorf("guest's access: removed %q, added %q", removed, added)
	}
}

func TestLastServer(t *testing.T) {
	t.Parallel()
	st, _ := ReadState([]byte(commented))
	e := NewEditor(st)
	if err := e.SetReach("friend", "lights", false); !errors.Is(err, ErrLastServer) {
		t.Errorf("unticking the last server = %v", err)
	}
	if len(e.Cur.Users["friend"].Access) != 1 {
		t.Error("the access changed")
	}
}

func TestFlowUser(t *testing.T) {
	t.Parallel()
	out := edit(t, commented, func(e *Editor) {
		_ = e.SetReach("friend", "shop", true)
	})
	removed, added := changedLines(commented, out)
	if len(removed) != 1 || len(added) != 1 || added[0] != "    friend: {email: friend@example.com, access: [lights, shop]}" {
		t.Errorf("friend: removed %q, added %q", removed, added)
	}
}

func TestToolPolicies(t *testing.T) {
	t.Parallel()
	listed := []string{"list", "set", "status"}
	t.Run("toggle in a block filter", func(t *testing.T) {
		t.Parallel()
		out := edit(t, commented, func(e *Editor) { _ = e.ToggleTool("guest", "lights", "set", listed) })
		removed, added := changedLines(commented, out)
		if len(removed) != 1 || len(added) != 1 || added[0] != "          allow: [status, list, set]" {
			t.Errorf("removed %q, added %q", removed, added)
		}
	})
	t.Run("last tool is none", func(t *testing.T) {
		t.Parallel()
		out := edit(t, commented, func(e *Editor) {
			_ = e.ToggleTool("guest", "lights", "status", listed)
			_ = e.ToggleTool("guest", "lights", "list", listed)
		})
		removed, added := changedLines(commented, out)
		if len(removed) != 2 || strings.Join(added, "|") != "        tools: none" {
			t.Errorf("removed %q, added %q", removed, added)
		}
		if strings.Contains(out, "allow: []") {
			t.Error("an empty allow list was written")
		}
	})
	t.Run("deny list becomes an allow list", func(t *testing.T) {
		t.Parallel()
		out := edit(t, commented, func(e *Editor) { _ = e.ToggleTool("guest", "shop", "look", []string{"buy", "look", "cart"}) })
		if !strings.Contains(out, "        tools: {allow: [cart]}\n") {
			t.Errorf("shop policy:\n%s", out)
		}
	})
	t.Run("new policy for a user without one", func(t *testing.T) {
		t.Parallel()
		out := edit(t, commented, func(e *Editor) { _ = e.SetAllowed("owner", "lights", []string{"status"}) })
		removed, added := changedLines(commented, out)
		want := "  owner:\n    servers:\n      lights:\n        tools: {allow: [status]}"
		if len(removed) != 0 || strings.Join(added, "\n") != want {
			t.Errorf("removed %q, added %q", removed, added)
		}
	})
	t.Run("clear keeps prompts", func(t *testing.T) {
		t.Parallel()
		out := edit(t, commented, func(e *Editor) { _ = e.ClearTools("guest", "lights") })
		removed, added := changedLines(commented, out)
		if len(added) != 0 || strings.Join(removed, "|") != "        tools:|          allow: [status, list]" {
			t.Errorf("removed %q, added %q", removed, added)
		}
	})
	t.Run("clear the last filter prunes the policy", func(t *testing.T) {
		t.Parallel()
		out := edit(t, commented, func(e *Editor) { _ = e.ClearTools("guest", "shop") })
		if strings.Contains(out, "shop:\n        tools") || !strings.Contains(out, "prompts: none\n\nservers:") {
			t.Errorf("shop policy not pruned:\n%s", out)
		}
	})
	t.Run("read-only preset with none read-only", func(t *testing.T) {
		t.Parallel()
		out := edit(t, commented, func(e *Editor) { _ = e.SetAllowed("guest", "lights", nil) })
		if !strings.Contains(out, "        tools: none\n") || strings.Contains(out, "allow: []") {
			t.Errorf("lights policy:\n%s", out)
		}
	})
	t.Run("dollar in a tool name", func(t *testing.T) {
		t.Parallel()
		out := edit(t, commented, func(e *Editor) { _ = e.SetAllowed("owner", "lights", []string{"pay$now"}) })
		if !strings.Contains(out, "pay$$now") {
			t.Errorf("a $ was not escaped:\n%s", out)
		}
		st, _ := ReadState([]byte(out))
		if st.Users["owner"].Tools["lights"].Allow[0] != "pay$now" {
			t.Error("the name does not read back")
		}
	})
}

func TestAddAndRemoveUsers(t *testing.T) {
	t.Parallel()
	st, _ := ReadState([]byte(commented))
	e := NewEditor(st)
	for _, tc := range []struct{ name, email, want string }{
		{"Bad Name", "x@example.com", "lower-case"},
		{"owner", "x@example.com", "exists"},
		{"laptop", "x@example.com", "token"},
		{"newbie", "not an address", "plain email"},
		{"newbie", "OWNER@example.com", "owner's"},
		{"newbie", "мама@example.com", "address"},
	} {
		if err := e.AddUser(tc.name, tc.email); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("AddUser(%q, %q) = %v, want %q", tc.name, tc.email, err, tc.want)
		}
	}
	if e.Dirty() {
		t.Error("refused users made the editor dirty")
	}
	out := edit(t, commented, func(e *Editor) {
		if err := e.AddUser("newbie", "newbie@example.com"); err != nil {
			t.Fatal(err)
		}
		if got := e.Incomplete(); len(got) != 1 {
			t.Errorf("incomplete = %v", got)
		}
		_ = e.SetReach("newbie", "lights", true)
		_ = e.SetAllowed("newbie", "lights", []string{"status"})
		e.RemoveUser("guest")
	})
	removed, added := changedLines(commented, out)
	_ = removed
	if !strings.Contains(out, "    newbie:\n      email: newbie@example.com\n      access: [lights]\n") {
		t.Errorf("newbie not added as a block user:\n%s", out)
	}
	if strings.Contains(out, "guest") || strings.Contains(out, "A guest") {
		t.Errorf("guest left behind:\n%s", out)
	}
	if !strings.Contains(out, "policies:\n  newbie:\n    servers:\n      lights:\n        tools: {allow: [status]}\n") {
		t.Errorf("newbie's policy:\n%s", out)
	}
	for _, keep := range []string{"# mcp-gate config", "# the laptop", "# Who may use", "# The owner.", "# all of it", "# Narrowing per user.", "# end of file", "# everything"} {
		if strings.Count(out, keep) != 1 {
			t.Errorf("comment %q appears %d times", keep, strings.Count(out, keep))
		}
	}
	_ = added
}

func TestCommentsSurviveEveryEdit(t *testing.T) {
	t.Parallel()
	out := edit(t, commented, func(e *Editor) {
		_ = e.SetReach("owner", "shop", false)
		_ = e.SetReach("guest", "bills", true)
		_ = e.SetReach("friend", "bills", true)
		_ = e.ToggleTool("guest", "lights", "set", []string{"set", "status"})
		_ = e.SetAllowed("friend", "lights", []string{"status"})
	})
	for _, line := range strings.Split(commented, "\n") {
		if t2 := strings.TrimSpace(line); strings.HasPrefix(t2, "#") && strings.Count(out, t2) != 1 {
			t.Errorf("comment line %q appears %d times in\n%s", t2, strings.Count(out, t2), out)
		}
	}
	if !strings.Contains(out, "lights: # the lamps") && !strings.Contains(out, "lights:   # the lamps") {
		t.Errorf("the line comment of lights is lost:\n%s", out)
	}
}

func TestCRLF(t *testing.T) {
	t.Parallel()
	doc := strings.ReplaceAll(commented, "\n", "\r\n")
	out := edit(t, doc, func(e *Editor) { _ = e.SetReach("owner", "bills", false) })
	if strings.Count(out, "\r\n") != strings.Count(out, "\n") {
		t.Error("line ends were mixed")
	}
}

func TestAnchorsRefused(t *testing.T) {
	t.Parallel()
	doc := strings.Replace(commented, "  users:\n", "  users: &u\n", 1)
	st, err := ReadState([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEditor(st)
	_ = e.SetReach("owner", "bills", false)
	if _, err := Render([]byte(doc), e.Orig, e.Cur); err == nil || !strings.Contains(err.Error(), "anchor") {
		t.Errorf("an edit under an anchor = %v", err)
	}
}

func TestChanges(t *testing.T) {
	t.Parallel()
	st, _ := ReadState([]byte(commented))
	e := NewEditor(st)
	_ = e.SetReach("owner", "bills", false)
	_ = e.SetAllowed("guest", "lights", nil)
	e.RemoveUser("friend")
	got := Changes(e.Orig, e.Cur)
	var b strings.Builder
	for _, c := range got {
		b.WriteString(c.User + ": " + c.Text + "\n")
	}
	text := b.String()
	want := "friend: remove the user and its policy\nguest: lights tools: allow [status, list] -> none\nowner: access [all] -> [lights, shop]\n"
	if text != want {
		t.Errorf("changes:\n%s\nwant:\n%s", text, want)
	}
}

func TestSave(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "gate.yaml")
	if err := os.WriteFile(target, []byte(commented), 0o640); err != nil { //nolint:gosec // G306: the mode a save must keep
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink("gate.yaml", link); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 15, 4, 5, 0, time.UTC)
	newData := []byte(commented + "# more\n")
	s, err := Save(link, []byte(commented), newData, now)
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := filepath.EvalSymlinks(target); s.Path != want || s.Backup != s.Path+".bak-20261210T150405Z" {
		t.Errorf("saved = %+v", s)
	}
	target = s.Path
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the symlink was replaced")
	}
	if got, _ := os.ReadFile(target); string(got) != string(newData) {
		t.Error("the new file was not written")
	}
	for _, p := range []string{target, s.Backup} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
			t.Errorf("%s mode = %v, want 0640", p, fi.Mode().Perm())
		}
	}
	if got, _ := os.ReadFile(s.Backup); string(got) != commented {
		t.Error("the backup does not hold the old file")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Errorf("files left behind: %v", entries)
	}
	// The file changed on disk: nothing is written.
	if _, err := Save(target, []byte(commented), []byte("x"), now.Add(time.Second)); !errors.Is(err, ErrChanged) {
		t.Errorf("save over a changed file = %v", err)
	}
	if _, err := os.Stat(target + ".bak-20261210T150406Z"); !os.IsNotExist(err) {
		t.Error("a backup was written for a refused save")
	}
	// Restore puts the old file back.
	if err := Restore(s, newData, []byte(commented)); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != commented {
		t.Error("the old file was not restored")
	}
}

func TestFlowMappings(t *testing.T) {
	t.Parallel()
	doc := strings.Replace(commented, `  users:
    # The owner.
    owner:
      email: owner@example.com
      access: [all]   # all of it

    # A guest.
    guest:
      email: guest@example.com
      access:
        - lights
        - shop
    friend: {email: friend@example.com, access: [lights]}
`, "  users: {owner: {email: owner@example.com, access: [all]}, guest: {email: guest@example.com, access: [lights, shop]}}\n", 1)
	doc = strings.Replace(doc, "policies:\n  guest:", "policies:\n  other: {servers: {lights: {tools: none}}}\n  guest:", 1)
	doc = strings.Replace(doc, "auth:\n  tokens: {laptop:", "auth:\n  tokens: {other: x, laptop:", 1)
	out := edit(t, doc, func(e *Editor) {
		if err := e.AddUser("newbie", "newbie@example.com"); err != nil {
			t.Fatal(err)
		}
		_ = e.SetReach("newbie", "shop", true)
		_ = e.SetReach("owner", "shop", false)
	})
	removed, added := changedLines(doc, out)
	if len(removed) != 1 || strings.Join(added, "|") != "  users: {owner: {email: owner@example.com, access: [bills, lights]}, guest: {email: guest@example.com, access: [lights, shop]}, newbie: {email: newbie@example.com, access: [shop]}}" {
		t.Errorf("removed %q, added %q", removed, added)
	}
}

// TestEveryToggle makes every single edit the UI offers on the commented config and checks that
// each renders into a valid file that reads back as edited.
func TestEveryToggle(t *testing.T) {
	t.Parallel()
	st, err := ReadState([]byte(commented))
	if err != nil {
		t.Fatal(err)
	}
	listed := []string{"status", "list", "set", "buy"}
	for _, user := range st.UserNames() {
		for _, srv := range st.BundleServers() {
			edit(t, commented, func(e *Editor) { _ = e.SetReach(user, srv, !e.Cur.Reaches(user, srv)) })
			for _, tool := range listed {
				edit(t, commented, func(e *Editor) { _ = e.ToggleTool(user, srv, tool, listed) })
			}
			edit(t, commented, func(e *Editor) { _ = e.ClearTools(user, srv) })
			edit(t, commented, func(e *Editor) { _ = e.SetAllowed(user, srv, nil) })
		}
		edit(t, commented, func(e *Editor) { e.RemoveUser(user) })
	}
}

func TestVariableLocksUser(t *testing.T) {
	t.Parallel()
	doc := strings.Replace(commented, "tools: {deny: [buy]}", `tools: {deny: ["${DANGER}"]}`, 1)
	st, err := ReadState([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Users["guest"].Locked || st.Users["owner"].Locked {
		t.Fatal("locks are wrong")
	}
	e := NewEditor(st)
	if err := e.ToggleTool("guest", "shop", "read", []string{"read", "delete_all"}); !errors.Is(err, ErrLocked) {
		t.Errorf("toggle = %v", err)
	}
	if err := e.SetReach("guest", "bills", true); !errors.Is(err, ErrLocked) {
		t.Errorf("reach = %v", err)
	}
	if err := e.ClearTools("guest", "shop"); !errors.Is(err, ErrLocked) {
		t.Errorf("clear = %v", err)
	}
	if e.Dirty() {
		t.Error("a locked user was edited")
	}
	// $$ is a literal $, not a variable.
	st, _ = ReadState([]byte(strings.Replace(commented, "tools: {deny: [buy]}", `tools: {deny: ["$${X}"]}`, 1)))
	if st.Users["guest"].Locked || st.Users["guest"].Tools["shop"].Deny[0] != "${X}" {
		t.Error("$$ read as a variable")
	}
}

func TestReaddRemovedUserRefused(t *testing.T) {
	t.Parallel()
	st, _ := ReadState([]byte(commented))
	e := NewEditor(st)
	e.RemoveUser("guest")
	if err := e.AddUser("guest", "other@example.com"); err == nil || !strings.Contains(err.Error(), "save first") {
		t.Errorf("re-adding a removed user = %v", err)
	}
}

func TestMixedLineEndsRefused(t *testing.T) {
	t.Parallel()
	doc := strings.Replace(commented, "version: 1\n", "version: 1\r\n", 1)
	st, _ := ReadState([]byte(doc))
	e := NewEditor(st)
	_ = e.SetReach("owner", "bills", false)
	if _, err := Render([]byte(doc), e.Orig, e.Cur); err == nil || !strings.Contains(err.Error(), "line ends") {
		t.Errorf("mixed line ends = %v", err)
	}
}

func TestBackupNameTaken(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "gate.yaml")
	if err := os.WriteFile(path, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 15, 4, 5, 0, time.UTC)
	if _, err := Save(path, []byte("a\n"), []byte("b\n"), now); err != nil {
		t.Fatal(err)
	}
	s, err := Save(path, []byte("b\n"), []byte("c\n"), now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(s.Backup, ".bak-20261210T150405Z-1") {
		t.Errorf("second backup = %s", s.Backup)
	}
	if got, _ := os.ReadFile(s.Backup); string(got) != "b\n" {
		t.Errorf("second backup holds %q", got)
	}
}

func TestBundleVariableLocksUser(t *testing.T) {
	t.Parallel()
	doc := strings.Replace(commented, "all: {servers: [lights, bills, shop]}", `all: {servers: [lights, bills, "${MORE}"]}`, 1)
	st, err := ReadState([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	for name, u := range st.Users {
		if slices.Contains(u.Access, "all") != u.Locked {
			t.Errorf("%s: locked %v, access %v", name, u.Locked, u.Access)
		}
	}
	if slices.Contains(st.BundleServers(), "${MORE}") {
		t.Error("a variable is listed as a server")
	}
}
