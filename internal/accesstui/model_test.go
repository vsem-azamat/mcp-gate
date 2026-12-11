package accesstui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/vsem-azamat/mcp-gate/internal/access"
	"github.com/vsem-azamat/mcp-gate/internal/control"
)

const doc = `version: 1
# remote users
remote:
  url: https://mcp.example.com
  listen: {addr: 127.0.0.1:9091}
  login: {issuer: https://accounts.example.com, clientID: x}
  clients: {redirectURIs: [https://chat.example.com/cb]}
  bundles:
    home: {servers: [bills, lights]}
  users:
    guest: {email: guest@example.com, access: [lights]}   # a guest
    owner: {email: owner@example.com, access: [home]}
servers:
  lights: {http: {url: https://lights.example.com/mcp}}
  bills: {http: {url: https://bills.example.com/mcp}}
  notes: {http: {url: https://notes.example.com/mcp}}
`

type fakeBackend struct {
	tools    map[string]control.ServerTools
	toolsErr error
	grants   []control.Grant
	revoked  []string
	checkErr error
	saved    [][]byte
	saveErr  error
	reload   error
	restored [][]byte
	checked  int
}

func (f *fakeBackend) Tools(context.Context) (map[string]control.ServerTools, error) {
	return f.tools, f.toolsErr
}

func (f *fakeBackend) Grants(context.Context) ([]control.Grant, error) {
	if f.toolsErr != nil {
		return nil, f.toolsErr
	}
	return f.grants, nil
}

func (f *fakeBackend) Revoke(_ context.Context, id string) error {
	f.revoked = append(f.revoked, id)
	var keep []control.Grant
	for _, g := range f.grants {
		if g.ID != id {
			keep = append(keep, g)
		}
	}
	f.grants = keep
	return nil
}

func (f *fakeBackend) Check(context.Context, []byte) ([]string, error) {
	f.checked++
	return nil, f.checkErr
}

func (f *fakeBackend) Reload(context.Context) error { return f.reload }

func (f *fakeBackend) Save(_, data []byte) (*access.Saved, error) {
	if f.saveErr != nil {
		return nil, f.saveErr
	}
	f.saved = append(f.saved, data)
	return &access.Saved{Path: "/etc/gate.yaml", Backup: "/etc/gate.yaml.bak-20261210T000000Z"}, nil
}

func (f *fakeBackend) Restore(_ *access.Saved, _, old []byte) error {
	f.restored = append(f.restored, old)
	return nil
}

func ptr(b bool) *bool { return &b }

func newBackend() *fakeBackend {
	return &fakeBackend{
		tools: map[string]control.ServerTools{
			"lights": {State: "ready", Tools: []control.Tool{
				{Name: "scan", Description: "Scan the house."},
				{Name: "set", Description: "Set a light.", ReadOnly: ptr(false)},
				{Name: "status", Description: "Line one.\nLine two \x1b[2J clear", ReadOnly: ptr(true)},
			}},
			"bills": {State: "ready", Tools: []control.Tool{{Name: "pay", ReadOnly: ptr(false)}}},
		},
		grants: []control.Grant{
			{ID: "aaaaaaaaaaaaaaaa", User: "guest", Bundle: "home", ClientName: "Chat\x1b]0;pwned\x07", RedirectHosts: []string{"chat.example.com"}, ExpiresAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
			{ID: "bbbbbbbbbbbbbbbb", User: "owner", Bundle: "home", ClientName: "Other"},
		},
	}
}

// start makes a model and runs its first command.
func start(t *testing.T, b *fakeBackend) *Model {
	t.Helper()
	st, err := access.ReadState([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	m := New(t.Context(), "/etc/gate.yaml", []byte(doc), st, b)
	run(m, m.Init())
	return m
}

// run feeds the messages of a command, and of the commands they return, back into m.
func run(m *Model, cmd tea.Cmd) {
	for cmd != nil {
		msg := cmd()
		if msg == nil {
			return
		}
		if _, ok := msg.(tea.QuitMsg); ok {
			return
		}
		_, cmd = m.Update(msg)
	}
}

// press sends keys to m, running the commands they return.
func press(m *Model, keys ...string) {
	for _, k := range keys {
		var msg tea.KeyPressMsg
		switch k {
		case "space":
			msg = tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
		case "enter":
			msg = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "tab":
			msg = tea.KeyPressMsg{Code: tea.KeyTab}
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		case "down":
			msg = tea.KeyPressMsg{Code: tea.KeyDown}
		case "up":
			msg = tea.KeyPressMsg{Code: tea.KeyUp}
		default:
			r := []rune(k)
			msg = tea.KeyPressMsg{Code: r[0], Text: k}
		}
		_, cmd := m.Update(msg)
		if cmd != nil {
			// Commands of the text input (cursor blinks) are not run.
			if m.mode == modeAddUser {
				continue
			}
			run(m, cmd)
		}
	}
}

func typeText(m *Model, s string) {
	for _, r := range s {
		_, _ = m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func TestToggleServerAndSave(t *testing.T) {
	t.Parallel()
	b := newBackend()
	m := start(t, b)
	// owner (second user) unticks bills (first server).
	press(m, "down", "tab", "space")
	if m.ed.Cur.Reaches("owner", "bills") {
		t.Fatal("bills still reached")
	}
	press(m, "s")
	if m.mode != modeConfirmSave || len(m.changes) != 1 || !strings.Contains(m.changes[0].Text, "access [home] -> [lights]") {
		t.Fatalf("save confirmation: mode %v, changes %+v", m.mode, m.changes)
	}
	press(m, "y")
	if len(b.saved) != 1 || b.checked != 1 {
		t.Fatalf("saved %d, checked %d", len(b.saved), b.checked)
	}
	if !strings.Contains(string(b.saved[0]), "    owner: {email: owner@example.com, access: [lights]}\n") ||
		!strings.Contains(string(b.saved[0]), "# a guest") {
		t.Errorf("saved file:\n%s", b.saved[0])
	}
	if m.statusErr || !strings.Contains(m.status, "Saved and applied") || m.ed.Dirty() {
		t.Errorf("after the save: %q, dirty %v", m.status, m.ed.Dirty())
	}
	if string(m.data) != string(b.saved[0]) {
		t.Error("the model does not hold the saved file")
	}
}

func TestSaveCheckFails(t *testing.T) {
	t.Parallel()
	b := newBackend()
	b.checkErr = errors.New("remote.users.owner.email: must be a plain email address")
	m := start(t, b)
	press(m, "down", "tab", "space", "s", "y")
	if len(b.saved) != 0 || !m.statusErr || !strings.Contains(m.status, "check failed") || !m.ed.Dirty() || m.mode != modeMessage {
		t.Errorf("saved %d, status %q, dirty %v", len(b.saved), m.status, m.ed.Dirty())
	}
	if view := ansi.Strip(m.render()); !strings.Contains(view, "remote.users.owner.email: must be a plain") {
		t.Errorf("the error is not shown whole:\n%s", view)
	}
	press(m, "x")
	if m.mode != modeNormal {
		t.Error("a key did not close the message")
	}
}

func TestSaveReloadFailsRestores(t *testing.T) {
	t.Parallel()
	b := newBackend()
	b.reload = &control.RemoteError{Msg: "cannot apply the config"}
	m := start(t, b)
	press(m, "down", "tab", "space", "s", "y")
	if len(b.restored) != 1 || string(b.restored[0]) != doc {
		t.Fatalf("restored %d", len(b.restored))
	}
	if !m.statusErr || m.mode != modeMessage || !strings.Contains(strings.Join(m.message, " "), "back in place") || !m.ed.Dirty() {
		t.Errorf("status %q, dirty %v", m.status, m.ed.Dirty())
	}
}

func TestSaveNoAnswerKeepsFile(t *testing.T) {
	t.Parallel()
	b := newBackend()
	b.reload = fmt.Errorf("%w: EOF", control.ErrNoAnswer)
	m := start(t, b)
	press(m, "down", "tab", "space", "s", "y")
	if len(b.saved) != 1 || len(b.restored) != 0 || m.ed.Dirty() || !strings.Contains(m.status, "did not answer") {
		t.Errorf("saved %d restored %d dirty %v status %q", len(b.saved), len(b.restored), m.ed.Dirty(), m.status)
	}
}

func TestPresetsNeedTheToolList(t *testing.T) {
	t.Parallel()
	b := newBackend()
	b.toolsErr = control.ErrUnreachable
	m := start(t, b)
	press(m, "tab", "down", "tab", "a")
	if f := m.ed.Tools("guest", "lights"); f != nil || !m.statusErr || !strings.Contains(m.status, "not known") {
		t.Errorf("a without the list: %+v, %q", f, m.status)
	}
	press(m, "r")
	if m.ed.Dirty() {
		t.Error("r without the list edited the policy")
	}
}

func TestSaveWithoutGate(t *testing.T) {
	t.Parallel()
	b := newBackend()
	b.toolsErr = control.ErrUnreachable
	b.reload = control.ErrUnreachable
	m := start(t, b)
	if !m.gateDown || !strings.Contains(m.status, "not reachable") {
		t.Errorf("status %q", m.status)
	}
	press(m, "down", "tab", "space", "s", "y")
	if len(b.saved) != 1 || len(b.restored) != 0 || !strings.Contains(m.status, "not reachable") {
		t.Errorf("saved %d restored %d status %q", len(b.saved), len(b.restored), m.status)
	}
}

func TestLastServerRefused(t *testing.T) {
	t.Parallel()
	m := start(t, newBackend())
	// guest reaches only lights, the second server.
	press(m, "tab", "down", "space")
	if !m.ed.Cur.Reaches("guest", "lights") || !m.statusErr || !strings.Contains(m.status, "remove the user") {
		t.Errorf("status %q", m.status)
	}
}

func TestTools(t *testing.T) {
	t.Parallel()
	m := start(t, newBackend())
	// guest, lights, tools pane.
	press(m, "tab", "down", "tab")
	rows := m.toolRows()
	if len(rows) != 3 || !rows[0].on || rows[0].kind != "?" || rows[1].kind != "write" || rows[2].kind != "read" {
		t.Fatalf("rows = %+v", rows)
	}
	press(m, "r")
	if f := m.ed.Tools("guest", "lights"); f == nil || strings.Join(f.Allow, ",") != "status" {
		t.Errorf("read-only preset = %+v", f)
	}
	press(m, "n")
	if f := m.ed.Tools("guest", "lights"); f == nil || !f.None {
		t.Errorf("none = %+v", f)
	}
	press(m, "down", "space") // tick set
	if f := m.ed.Tools("guest", "lights"); f == nil || strings.Join(f.Allow, ",") != "set" {
		t.Errorf("after ticking set = %+v", f)
	}
	press(m, "space") // untick it again: none, never an empty allow list
	if f := m.ed.Tools("guest", "lights"); f == nil || !f.None || f.Allow != nil {
		t.Errorf("after unticking set = %+v", f)
	}
	press(m, "a")
	if f := m.ed.Tools("guest", "lights"); f == nil || len(f.Allow) != 3 {
		t.Errorf("all = %+v", f)
	}
	press(m, "c")
	if f := m.ed.Tools("guest", "lights"); f != nil {
		t.Errorf("cleared = %+v", f)
	}
	on, total := m.toolCount("guest", "lights")
	if on != 3 || total != 3 {
		t.Errorf("count = %d/%d", on, total)
	}
}

func TestAddAndRemoveUser(t *testing.T) {
	t.Parallel()
	m := start(t, newBackend())
	press(m, "a")
	if m.mode != modeAddUser {
		t.Fatal("no form")
	}
	typeText(m, "new")
	press(m, "enter")
	typeText(m, "not an address")
	press(m, "enter")
	if m.mode != modeAddUser || !m.statusErr || !strings.Contains(m.status, "email") {
		t.Fatalf("an invalid address: mode %v status %q", m.mode, m.status)
	}
	m.email.SetValue("new@example.com")
	press(m, "enter")
	if m.mode != modeNormal || m.ed.Cur.Users["new"] == nil || m.currentUser() != "new" || m.pane != paneServers {
		t.Fatalf("user not added: mode %v status %q", m.mode, m.status)
	}
	press(m, "s")
	if m.mode == modeConfirmSave || !strings.Contains(m.status, "reaches no server") {
		t.Errorf("a user reaching nothing was offered for saving: %q", m.status)
	}
	press(m, "down", "space", "s")
	if m.mode != modeConfirmSave {
		t.Fatalf("no save confirmation: %q", m.status)
	}
	press(m, "n")
	// Remove guest.
	press(m, "shift+tab")
	m.pane, m.user = paneUsers, 0
	press(m, "x", "y")
	if m.ed.Cur.Users["guest"] != nil {
		t.Error("guest not removed")
	}
}

func TestSignins(t *testing.T) {
	t.Parallel()
	b := newBackend()
	m := start(t, b)
	press(m, "g")
	if m.mode != modeSignins || len(m.grants) != 2 {
		t.Fatalf("mode %v grants %d", m.mode, len(m.grants))
	}
	view := m.render()
	if strings.Contains(view, "\x1b]0;pwned") || !strings.Contains(view, `\u{001B}`) {
		t.Errorf("a client name's escape sequence reached the screen:\n%q", view)
	}
	press(m, "x", "y")
	if len(b.revoked) != 1 || b.revoked[0] != "aaaaaaaaaaaaaaaa" || len(m.grants) != 1 || m.mode != modeSignins {
		t.Errorf("revoked %v grants %d mode %v", b.revoked, len(m.grants), m.mode)
	}
	press(m, "down", "x", "n")
	if len(b.revoked) != 1 {
		t.Error("revoked without confirmation")
	}
	press(m, "esc")
	if m.mode != modeNormal {
		t.Error("esc did not leave the sign-ins")
	}
}

func TestQuitWithUnsavedChanges(t *testing.T) {
	t.Parallel()
	m := start(t, newBackend())
	press(m, "down", "tab", "space", "q")
	if m.quitting || m.mode != modeConfirmQuit {
		t.Fatal("quit without asking")
	}
	press(m, "n")
	if m.quitting {
		t.Fatal("quit after n")
	}
	press(m, "q", "y")
	if !m.quitting {
		t.Fatal("did not quit")
	}
}

func TestViewFitsAndIsClean(t *testing.T) {
	t.Parallel()
	m := start(t, newBackend())
	press(m, "tab", "down", "tab", "down", "down") // guest, lights, status
	for _, size := range [][2]int{{80, 24}, {120, 40}} {
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		view := m.render()
		lines := strings.Split(view, "\n")
		if len(lines) > size[1] {
			t.Errorf("%dx%d: %d lines", size[0], size[1], len(lines))
		}
		for _, l := range lines {
			if w := ansi.StringWidth(l); w > size[0] {
				t.Errorf("%dx%d: a line is %d wide: %q", size[0], size[1], w, ansi.Strip(l))
			}
		}
		plain := ansi.Strip(view)
		if strings.Contains(view, "\x1b[2J") || !strings.Contains(plain, `\u{001B}[2J`) {
			t.Errorf("the description's escape sequence was not neutralized:\n%s", plain)
		}
		for _, want := range []string{"guest · servers", "lights · tools", "[x] status", "read", "Line one. Line two"} {
			if !strings.Contains(plain, want) {
				t.Errorf("%dx%d: %q not shown:\n%s", size[0], size[1], want, plain)
			}
		}
	}
}

func TestServerOutsideBundle(t *testing.T) {
	t.Parallel()
	b := newBackend()
	m := start(t, b)
	if got := strings.Join(m.servers(), ","); got != "bills,lights,notes" {
		t.Fatalf("server rows = %s", got)
	}
	// guest (first user) ticks notes (third server), which is in no bundle.
	press(m, "tab", "down", "down")
	if v := ansi.Strip(m.render()); !strings.Contains(v, "no bundle") || !strings.Contains(v, "notes · in no bundle") {
		t.Errorf("notes is not marked as outside the bundles:\n%s", v)
	}
	press(m, "space")
	if !m.ed.Cur.Reaches("guest", "notes") || m.ed.Cur.Reaches("owner", "notes") {
		t.Fatal("only guest should reach notes")
	}
	press(m, "s")
	var lines strings.Builder
	for _, c := range m.changes {
		lines.WriteString(c.User + ": " + c.Text + "\n")
	}
	text := lines.String()
	want := "bundle home: add notes, reached by guest\nguest: access [lights] -> [lights, notes]\nowner: access [home] -> [bills, lights]\n"
	if m.mode != modeConfirmSave || text != want {
		t.Fatalf("save confirmation: mode %v, changes:\n%s", m.mode, text)
	}
	press(m, "y")
	if len(b.saved) != 1 || !strings.Contains(string(b.saved[0]), "    home: {servers: [bills, lights, notes]}\n") {
		t.Errorf("saved file:\n%s", b.saved)
	}
}
