// Package accesstui is the terminal UI of mcp-gate access: a thin bubbletea layer over the edit
// layer of internal/access and the control socket. Everything it does outside the process goes
// through a Backend, so that its Update can be driven by tests with key messages.
package accesstui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/vsem-azamat/mcp-gate/internal/access"
	"github.com/vsem-azamat/mcp-gate/internal/control"
)

// Backend is what the UI does outside the process.
type Backend interface {
	// Tools returns the tools every enabled server lists; control.ErrUnreachable when the
	// gate is not reachable.
	Tools(ctx context.Context) (map[string]control.ServerTools, error)
	Grants(ctx context.Context) ([]control.Grant, error)
	Revoke(ctx context.Context, id string) error
	// Check checks a config file as mcp-gate check does, through the gate or else locally.
	Check(ctx context.Context, data []byte) (warnings []string, err error)
	// Reload reloads the gate; control.ErrUnreachable when it is not reachable.
	Reload(ctx context.Context) error
	// Save replaces the config file, which must still hold old, by data; Restore undoes it.
	Save(old, data []byte) (*access.Saved, error)
	Restore(s *access.Saved, data, old []byte) error
}

// Panes.
const (
	paneUsers = iota
	paneServers
	paneTools
)

// Modes: what the keys act on.
type mode int

const (
	modeNormal mode = iota
	modeAddUser
	modeConfirmRemove
	modeConfirmSave
	modeBusy
	modeSignins
	modeConfirmRevoke
	modeConfirmQuit
	modeMessage
)

// Model is the UI's state.
type Model struct {
	backend Backend
	path    string
	data    []byte
	ed      *access.Editor

	tools    map[string]control.ServerTools
	gateDown bool // the last request found no gate

	pane            int
	user, srv, tool int // cursors
	width, height   int
	mode            mode
	status          string
	statusErr       bool
	changes         []access.Change
	pending         []byte // the file a confirmed save writes
	name, email     textinput.Model
	formField       int
	grants          []control.Grant
	grant           int
	grantsLoaded    bool
	quitting        bool
	ctx             context.Context //nolint:containedctx // the UI's commands run under the command's context
	removeTarget    string
	revokeTarget    string
	// message is shown whole in modeMessage, under messageTitle: an error too long for the
	// status line.
	messageTitle string
	message      []string
}

// New returns the UI for the config file at path, which holds data.
func New(ctx context.Context, path string, data []byte, st *access.State, b Backend) *Model {
	m := &Model{
		backend: b, path: path, data: data, ed: access.NewEditor(st), ctx: ctx,
		width: 80, height: 24, name: textinput.New(), email: textinput.New(),
	}
	m.name.Placeholder = "name, such as guest"
	m.name.CharLimit = 63
	m.email.Placeholder = "guest@example.com"
	m.email.CharLimit = 254
	return m
}

// Messages of the commands.
type (
	toolsMsg struct {
		tools map[string]control.ServerTools
		err   error
	}
	grantsMsg struct {
		grants []control.Grant
		err    error
	}
	revokedMsg struct{ err error }
	savedMsg   struct {
		data     []byte
		backup   string
		warnings []string
		noGate   bool
		// unknown is set when the gate took the reload but its answer was lost.
		unknown error
		err     error
		stage   string
	}
)

// Init asks the gate for the tool lists.
func (m *Model) Init() tea.Cmd { return m.fetchTools() }

func (m *Model) fetchTools() tea.Cmd {
	return func() tea.Msg {
		t, err := m.backend.Tools(m.ctx)
		return toolsMsg{t, err}
	}
}

func (m *Model) fetchGrants() tea.Cmd {
	return func() tea.Msg {
		g, err := m.backend.Grants(m.ctx)
		return grantsMsg{g, err}
	}
}

func (m *Model) setStatus(err bool, format string, args ...any) {
	m.status, m.statusErr = fmt.Sprintf(format, args...), err
}

// Update handles a message.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case toolsMsg:
		defer func() { m.tool = clamp(m.tool, len(m.toolRows())) }()
		if msg.err != nil {
			m.gateDown = errors.Is(msg.err, control.ErrUnreachable)
			if m.gateDown {
				m.setStatus(true, "The gate is not reachable: no tools or sign-ins; a save is checked with this shell's environment.")
			} else {
				m.setStatus(true, "Tools: %s", clean(msg.err.Error()))
			}
			return m, nil
		}
		m.gateDown, m.tools = false, msg.tools
		return m, nil
	case grantsMsg:
		m.grantsLoaded = true
		if msg.err != nil {
			m.grants = nil
			m.setStatus(true, "Sign-ins: %s", errText(msg.err))
			return m, nil
		}
		m.grants = msg.grants
		m.grant = min(m.grant, max(0, len(m.grants)-1))
		return m, nil
	case revokedMsg:
		m.mode = modeSignins
		if msg.err != nil {
			m.setStatus(true, "Revoke: %s", errText(msg.err))
		} else {
			m.setStatus(false, "Sign-in revoked.")
		}
		return m, m.fetchGrants()
	case savedMsg:
		return m.saved(msg)
	case tea.KeyPressMsg:
		return m.key(msg)
	}
	if m.mode == modeAddUser {
		var cmd tea.Cmd
		if m.formField == 0 {
			m.name, cmd = m.name.Update(msg)
		} else {
			m.email, cmd = m.email.Update(msg)
		}
		return m, cmd
	}
	return m, nil
}

func errText(err error) string {
	if errors.Is(err, control.ErrUnreachable) {
		return "the gate is not reachable"
	}
	return clean(err.Error())
}

func (m *Model) key(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := k.String()
	if key == "ctrl+c" {
		m.quitting = true
		return m, tea.Quit
	}
	switch m.mode {
	case modeBusy:
		return m, nil
	case modeMessage:
		m.mode = modeNormal
		return m, nil
	case modeAddUser:
		return m.formKey(k)
	case modeConfirmRemove:
		m.mode = modeNormal
		if key == "y" {
			m.ed.RemoveUser(m.removeTarget)
			m.user = min(m.user, max(0, len(m.users())-1))
			m.setStatus(false, "User %s removed; s saves.", clean(m.removeTarget))
		} else {
			m.setStatus(false, "Not removed.")
		}
		return m, nil
	case modeConfirmSave:
		if key == "y" {
			m.mode = modeBusy
			m.setStatus(false, "Checking and saving…")
			return m, m.save(m.pending)
		}
		m.mode = modeNormal
		m.setStatus(false, "Not saved.")
		return m, nil
	case modeConfirmQuit:
		if key == "y" || key == "q" {
			m.quitting = true
			return m, tea.Quit
		}
		m.mode = modeNormal
		m.setStatus(false, "")
		return m, nil
	case modeSignins:
		return m.signinsKey(key)
	case modeConfirmRevoke:
		if key == "y" {
			m.mode = modeBusy
			id := m.revokeTarget
			return m, func() tea.Msg { return revokedMsg{m.backend.Revoke(m.ctx, id)} }
		}
		m.mode = modeSignins
		m.setStatus(false, "Not revoked.")
		return m, nil
	case modeNormal:
	}
	switch key {
	case "q":
		if m.ed.Dirty() {
			m.mode = modeConfirmQuit
			m.setStatus(true, "Unsaved changes. Quit without saving? y quits, any other key stays.")
			return m, nil
		}
		m.quitting = true
		return m, tea.Quit
	case "tab", "right", "l":
		m.pane = min(m.pane+1, paneTools)
	case "shift+tab", "left", "h":
		m.pane = max(m.pane-1, paneUsers)
	case "up", "k":
		m.move(-1)
	case "down", "j":
		m.move(1)
	case "pgup":
		m.move(-10)
	case "pgdown":
		m.move(10)
	case "s":
		return m.askSave()
	case "g":
		m.mode, m.grantsLoaded = modeSignins, false
		m.setStatus(false, "")
		return m, m.fetchGrants()
	case "R":
		m.setStatus(false, "Reading the tool lists again…")
		return m, m.fetchTools()
	default:
		return m.paneKey(key)
	}
	return m, nil
}

func (m *Model) paneKey(key string) (tea.Model, tea.Cmd) {
	switch m.pane {
	case paneUsers:
		switch key {
		case "a", "+":
			m.mode, m.formField = modeAddUser, 0
			m.name.SetValue("")
			m.email.SetValue("")
			m.email.Blur()
			m.setStatus(false, "")
			return m, m.name.Focus()
		case "x", "delete":
			if u := m.currentUser(); u != "" {
				m.mode, m.removeTarget = modeConfirmRemove, u
				m.setStatus(true, "Remove the user %s and its policy? y removes, any other key keeps it.", clean(u))
			}
		case "enter", "space":
			m.pane = paneServers
		}
	case paneServers:
		switch key {
		case "space", "enter":
			m.toggleServer()
		}
	case paneTools:
		m.toolsKey(key)
	}
	return m, nil
}

func (m *Model) toggleServer() {
	u, s := m.currentUser(), m.currentServer()
	if u == "" || s == "" {
		return
	}
	on := !m.ed.Cur.Reaches(u, s)
	if err := m.ed.SetReach(u, s, on); err != nil {
		m.setStatus(true, "%s", clean(err.Error()))
		return
	}
	m.setStatus(false, "")
}

func (m *Model) toolsKey(key string) {
	u, s := m.currentUser(), m.currentServer()
	if u == "" || s == "" {
		return
	}
	rows := m.toolRows()
	listed := m.listedNames(s)
	if _, known := m.tools[s]; (key == "a" || key == "r") && (!known || len(listed) == 0) {
		// Without the list, "all" or "read-only" would write tools: none.
		m.setStatus(true, "The gate's list of tools of %s is not known: tick tools one by one, or c for no policy.", clean(s))
		return
	}
	var err error
	switch key {
	case "space", "enter":
		if m.tool < len(rows) {
			err = m.ed.ToggleTool(u, s, rows[m.tool].name, listed)
		}
	case "a":
		err = m.ed.SetAllowed(u, s, listed)
	case "r":
		var ro []string
		for _, t := range m.tools[s].Tools {
			if t.ReadOnly != nil && *t.ReadOnly {
				ro = append(ro, t.Name)
			}
		}
		err = m.ed.SetAllowed(u, s, ro)
		if err == nil && len(ro) == 0 {
			m.setStatus(false, "No listed tool is read-only: tools: none.")
			return
		}
	case "n":
		err = m.ed.SetAllowed(u, s, nil)
	case "c":
		if err = m.ed.ClearTools(u, s); err == nil {
			m.setStatus(false, "No tool policy: every tool, also those the server adds later.")
			return
		}
	default:
		return
	}
	m.tool = clamp(m.tool, len(m.toolRows()))
	if err != nil {
		m.setStatus(true, "%s", clean(err.Error()))
		return
	}
	m.setStatus(false, "")
}

func (m *Model) formKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "esc":
		m.mode = modeNormal
		m.setStatus(false, "No user added.")
		return m, nil
	case "tab", "down", "up", "shift+tab":
		m.formField = 1 - m.formField
	case "enter":
		if m.formField == 0 {
			m.formField = 1
			break
		}
		name, email := strings.TrimSpace(m.name.Value()), strings.TrimSpace(m.email.Value())
		if err := m.ed.AddUser(name, email); err != nil {
			m.setStatus(true, "%s", clean(err.Error()))
			return m, nil
		}
		m.mode = modeNormal
		m.user = slices.Index(m.users(), name)
		m.pane = paneServers
		m.setStatus(false, "User %s added: tick the servers it may reach, then s saves.", clean(name))
		return m, nil
	default:
		var cmd tea.Cmd
		if m.formField == 0 {
			m.name, cmd = m.name.Update(k)
		} else {
			m.email, cmd = m.email.Update(k)
		}
		return m, cmd
	}
	if m.formField == 0 {
		m.email.Blur()
		return m, m.name.Focus()
	}
	m.name.Blur()
	return m, m.email.Focus()
}

func (m *Model) signinsKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc", "g", "q":
		m.mode = modeNormal
		m.setStatus(false, "")
	case "up", "k":
		m.grant = max(0, m.grant-1)
	case "down", "j":
		m.grant = min(max(0, len(m.grants)-1), m.grant+1)
	case "r", "R":
		return m, m.fetchGrants()
	case "x", "delete":
		if m.grant < len(m.grants) {
			g := m.grants[m.grant]
			m.mode, m.revokeTarget = modeConfirmRevoke, g.ID
			m.setStatus(true, "Revoke the sign-in of %s through %s? It loses access at once. y revokes.", clean(g.User), clean(clientLabel(g)))
		}
	}
	return m, nil
}

// askSave renders the edits and shows them for confirmation.
func (m *Model) askSave() (tea.Model, tea.Cmd) {
	if !m.ed.Dirty() {
		m.setStatus(false, "Nothing to save.")
		return m, nil
	}
	if inc := m.ed.Incomplete(); len(inc) > 0 {
		m.setStatus(true, "The user %s reaches no server yet: tick one, or remove the user.", clean(inc[0]))
		return m, nil
	}
	out, err := access.Render(m.data, m.ed.Orig, m.ed.Cur)
	if err != nil {
		m.setStatus(true, "Cannot write the edits: %s", clean(err.Error()))
		return m, nil
	}
	m.pending, m.changes, m.mode = out, access.Changes(m.ed.Orig, m.ed.Cur), modeConfirmSave
	m.setStatus(false, "Save these changes and reload the gate? y saves, any other key goes back.")
	return m, nil
}

// save checks, writes and applies a file; it runs as a command.
func (m *Model) save(data []byte) tea.Cmd {
	old := m.data
	return func() tea.Msg {
		warnings, err := m.backend.Check(m.ctx, data)
		if err != nil {
			return savedMsg{err: err, stage: "check"}
		}
		saved, err := m.backend.Save(old, data)
		if err != nil {
			return savedMsg{err: err, stage: "write"}
		}
		if err := m.backend.Reload(m.ctx); err != nil {
			switch {
			case errors.Is(err, control.ErrUnreachable):
				return savedMsg{data: data, backup: saved.Backup, warnings: warnings, noGate: true}
			case errors.Is(err, control.ErrNoAnswer):
				// The reload may have applied the file: it stays, and the log tells.
				return savedMsg{data: data, backup: saved.Backup, unknown: err}
			}
			if rerr := m.backend.Restore(saved, data, old); rerr != nil {
				return savedMsg{err: fmt.Errorf("%w; restoring the previous file failed too: %w", err, rerr), stage: "reload"}
			}
			return savedMsg{err: fmt.Errorf("%w; the previous file is back in place", err), stage: "reload"}
		}
		return savedMsg{data: data, backup: saved.Backup, warnings: warnings}
	}
}

func (m *Model) saved(msg savedMsg) (tea.Model, tea.Cmd) {
	m.mode = modeNormal
	if msg.err != nil {
		switch msg.stage {
		case "check":
			m.messageTitle = "Not saved: the new file fails the check"
			m.setStatus(true, "Not saved: the check failed. Your edits are kept.")
		case "write":
			m.messageTitle = "Not saved: the file could not be written"
			m.setStatus(true, "Not saved. Your edits are kept.")
		default:
			m.messageTitle = "The gate did not reload the new file"
			m.setStatus(true, "Not applied. Your edits are kept.")
		}
		m.message, m.mode = strings.Split(msg.err.Error(), "\n"), modeMessage
		return m, nil
	}
	st, err := access.ReadState(msg.data)
	if err != nil {
		m.setStatus(true, "Saved, but the file does not read back: %s", clean(err.Error()))
		return m, nil
	}
	m.data, m.ed = msg.data, access.NewEditor(st)
	if msg.unknown != nil {
		m.setStatus(true, "Saved (backup %s), but the gate's reload did not answer (%s): see its log.", clean(msg.backup), clean(oneLine(msg.unknown.Error())))
		return m, nil
	}
	if msg.noGate {
		m.setStatus(true, "Saved (backup %s), but the gate is not reachable: it applies the file when it starts or reloads.", clean(msg.backup))
		return m, nil
	}
	note := ""
	if len(msg.warnings) > 0 {
		note = " Warning: " + clean(oneLine(msg.warnings[0]))
	}
	m.setStatus(false, "Saved and applied (backup %s).%s", clean(msg.backup), note)
	return m, m.fetchTools()
}

// oneLine joins the lines of a multi-line error.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", "; ")), " ")
}

func (m *Model) move(d int) {
	switch m.pane {
	case paneUsers:
		m.user = clamp(m.user+d, len(m.users()))
		m.srv, m.tool = clamp(m.srv, len(m.servers())), 0
	case paneServers:
		m.srv = clamp(m.srv+d, len(m.servers()))
		m.tool = 0
	case paneTools:
		m.tool = clamp(m.tool+d, len(m.toolRows()))
	}
}

func clamp(i, n int) int {
	if n == 0 {
		return 0
	}
	return min(max(i, 0), n-1)
}

func (m *Model) users() []string { return m.ed.Cur.UserNames() }

// servers are the rows of the servers pane: the servers of the bundles and those that could
// join one, sorted, so that a server keeps its row when ticking adds it to a bundle.
func (m *Model) servers() []string {
	return slices.Sorted(slices.Values(append(m.ed.Cur.BundleServers(), m.ed.Cur.OutsideServers()...)))
}

func (m *Model) currentUser() string {
	u := m.users()
	if m.user < len(u) {
		return u[m.user]
	}
	return ""
}

func (m *Model) currentServer() string {
	s := m.servers()
	if m.srv < len(s) {
		return s[m.srv]
	}
	return ""
}

// listedNames returns the names of the tools the gate lists for a server.
func (m *Model) listedNames(server string) []string {
	var out []string
	for _, t := range m.tools[server].Tools {
		out = append(out, t.Name)
	}
	return out
}

// toolRow is a row of the tools pane.
type toolRow struct {
	name   string
	on     bool
	kind   string // read, write, ?, or not listed
	desc   string
	listed bool
}

// toolRows returns the rows of the tools pane for the current user and server: the listed tools,
// then the names the policy allows that the gate does not list.
func (m *Model) toolRows() []toolRow {
	u, s := m.currentUser(), m.currentServer()
	if u == "" || s == "" {
		return nil
	}
	f := m.ed.Tools(u, s)
	var rows []toolRow
	listed := map[string]bool{}
	for _, t := range m.tools[s].Tools {
		kind := "?"
		if t.ReadOnly != nil {
			kind = "write"
			if *t.ReadOnly {
				kind = "read"
			}
		}
		desc := t.Description
		if t.Title != "" {
			desc = t.Title + ": " + desc
		}
		rows = append(rows, toolRow{name: t.Name, on: f.Lets(t.Name), kind: kind, desc: desc, listed: true})
		listed[t.Name] = true
	}
	if f != nil {
		for _, n := range f.Allow {
			if !listed[n] {
				rows = append(rows, toolRow{name: n, on: true, kind: "not listed", desc: "The policy allows this name; the gate does not list such a tool now."})
			}
		}
	}
	return rows
}

// toolCount returns how many listed tools of a server a user may call, and how many there are;
// total is -1 when the gate's list is not known.
func (m *Model) toolCount(user, server string) (on, total int) {
	st, ok := m.tools[server]
	if !ok {
		return 0, -1
	}
	f := m.ed.Tools(user, server)
	for _, t := range st.Tools {
		if f.Lets(t.Name) {
			on++
		}
	}
	return on, len(st.Tools)
}

// clientLabel names the client of a grant.
func clientLabel(g control.Grant) string {
	switch {
	case g.ClientName != "":
		return g.ClientName
	case g.ClientID != "":
		return g.ClientID
	default:
		return "unnamed client"
	}
}
