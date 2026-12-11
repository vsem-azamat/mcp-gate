package accesstui

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/vsem-azamat/mcp-gate/internal/toolpins"
)

// clean makes text from the config, the gate or a server safe to show: every character a
// terminal does not show as itself, such as an escape sequence, is written as \u{XXXX}, and
// tabs as spaces.
func clean(s string) string {
	return strings.ReplaceAll(toolpins.Visible(s), "\t", " ")
}

// cleanText is clean for a description: its lines and runs of space joined into one line.
func cleanText(s string) string {
	return clean(strings.Join(strings.Fields(s), " "))
}

var (
	borderStyle  = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("8"))
	focusStyle   = borderStyle.BorderForeground(lipgloss.Color("12"))
	titleStyle   = lipgloss.NewStyle().Bold(true)
	cursorStyle  = lipgloss.NewStyle().Reverse(true)
	dimStyle     = lipgloss.NewStyle().Faint(true)
	errStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	okStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	minWidth     = 80
	minHeight    = 24
	footerHeight = 3
)

// View draws the UI.
func (m *Model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	return v
}

func (m *Model) render() string {
	if m.quitting {
		return ""
	}
	w, h := max(m.width, minWidth), max(m.height, minHeight)
	bodyH := h - footerHeight
	var body string
	switch m.mode {
	case modeAddUser:
		body = m.box("Add a user", w, bodyH, true, m.formLines())
	case modeConfirmSave:
		body = m.box("Save "+clean(m.path), w, bodyH, true, m.changeLines(bodyH-3))
	case modeSignins, modeConfirmRevoke:
		cursor := -1
		if len(m.grants) > 0 {
			cursor = m.grant
		}
		body = m.list("Sign-ins", w, bodyH, true, m.grantLines(w-2), cursor)
	case modeMessage:
		var lines []string
		for _, l := range m.message {
			lines = append(lines, strings.Split(ansi.Wrap(clean(l), w-4, " "), "\n")...)
		}
		body = m.box(m.messageTitle, w, bodyH, true, append([]string{""}, lines...))
	case modeNormal, modeConfirmRemove, modeBusy, modeConfirmQuit:
		body = m.panes(w, bodyH)
	}
	status := ansi.Truncate(m.status, w, "…")
	switch {
	case m.statusErr:
		status = errStyle.Render(status)
	case status != "":
		status = okStyle.Render(status)
	}
	return lipgloss.JoinVertical(lipgloss.Left, body,
		ansi.Truncate(m.detail(), w, "…"), status, dimStyle.Render(ansi.Truncate(m.help(), w, "…")))
}

// panes draws the users, servers and tools panes side by side.
func (m *Model) panes(w, h int) string {
	w1 := max(20, w*24/100)
	w2 := max(28, w*36/100)
	w3 := w - w1 - w2
	u := m.currentUser()
	var users []string
	bundled := m.ed.Cur.BundleServers()
	for _, name := range m.users() {
		n := 0
		for _, s := range bundled {
			if m.ed.Cur.Reaches(name, s) {
				n++
			}
		}
		users = append(users, row(clean(name), fmt.Sprintf("%d/%d", n, len(bundled)), w1-3))
	}
	users = append(users, dimStyle.Render("+ add (a)"))
	userCursor := m.user
	if len(m.users()) == 0 {
		userCursor = -1
	}
	var servers []string
	for _, s := range m.servers() {
		mark := "[ ]"
		if m.ed.Cur.Reaches(u, s) {
			mark = "[x]"
		}
		count := ""
		if on, total := m.toolCount(u, s); total >= 0 && m.ed.Cur.Reaches(u, s) {
			count = fmt.Sprintf("%d/%d", on, total)
		}
		if !slices.Contains(bundled, s) {
			count = "no bundle"
		}
		if m.ed.Cur.Disabled[s] {
			count = "off " + count
		}
		servers = append(servers, row(mark+" "+clean(s), count, w2-3))
	}
	var tools []string
	rows := m.toolRows()
	for _, r := range rows {
		mark := "[ ]"
		if r.on {
			mark = "[x]"
		}
		tools = append(tools, row(mark+" "+clean(r.name), r.kind, w3-3))
	}
	if len(rows) == 0 && m.currentServer() != "" {
		switch {
		case m.gateDown:
			tools = append(tools, dimStyle.Render("gate not reachable"))
		case m.tools == nil:
			tools = append(tools, dimStyle.Render("reading…"))
		default:
			st, ok := m.tools[m.currentServer()]
			switch {
			case !ok:
				tools = append(tools, dimStyle.Render("not served by the gate"))
			default:
				tools = append(tools, dimStyle.Render("no tools listed ("+clean(st.State)+")"))
			}
		}
	}
	srvTitle, toolTitle := "Servers", "Tools"
	if u != "" {
		srvTitle = clean(u) + " · servers"
	}
	if s := m.currentServer(); s != "" {
		toolTitle = clean(s) + " · tools"
	}
	return lipgloss.JoinHorizontal(lipgloss.Top,
		m.list("Users", w1, h, m.pane == paneUsers, users, userCursor),
		m.list(srvTitle, w2, h, m.pane == paneServers, servers, m.srv),
		m.list(toolTitle, w3, h, m.pane == paneTools, tools, m.tool))
}

// row puts right at the right end of a line of width w after left.
func row(left, right string, w int) string {
	left = ansi.Truncate(left, max(1, w-len(right)-1), "…")
	pad := w - ansi.StringWidth(left) - ansi.StringWidth(right)
	if pad < 1 {
		pad = 1
	}
	return left + strings.Repeat(" ", pad) + right
}

// list draws a pane: its title and as many of its lines as fit, scrolled to show the cursor.
func (m *Model) list(title string, w, h int, focused bool, lines []string, cursor int) string {
	inner := h - 3 // borders and title
	start := 0
	if cursor >= inner {
		start = cursor - inner + 1
	}
	out := []string{titleStyle.Render(ansi.Truncate(title, w-2, "…"))}
	for i := start; i < len(lines) && i < start+inner; i++ {
		// A gutter marks the cursor, so that it shows in a pane without focus too.
		l, gutter := ansi.Truncate(lines[i], w-3, "…"), " "
		if i == cursor {
			gutter = "▸"
			if focused {
				l = cursorStyle.Render(l + strings.Repeat(" ", max(0, w-3-ansi.StringWidth(l))))
			}
		}
		out = append(out, gutter+l)
	}
	st := borderStyle
	if focused {
		st = focusStyle
	}
	return st.Width(w).Height(h).Render(strings.Join(out, "\n"))
}

// box draws a full-width pane.
func (m *Model) box(title string, w, h int, focused bool, lines []string) string {
	return m.list(title, w, h, focused, lines, -1)
}

func (m *Model) formLines() []string {
	label := func(i int, s string) string {
		if m.formField == i {
			return "▸ " + s
		}
		return "  " + s
	}
	return []string{
		"",
		label(0, "Name:    ") + m.name.View(),
		label(1, "Email:   ") + m.email.View(),
		"",
		"The name is the user's principal in audit lines and the key of its policy.",
		"The address is the one the login provider must report as verified.",
	}
}

func (m *Model) changeLines(room int) []string {
	out := []string{"", "These changes go into the config file; the previous one is kept as a backup:", ""}
	for i, c := range m.changes {
		if len(out) >= room-1 && i < len(m.changes)-1 {
			out = append(out, fmt.Sprintf("  … and %d more changes", len(m.changes)-i))
			break
		}
		out = append(out, "  "+clean(c.User)+": "+clean(c.Text))
	}
	return out
}

func (m *Model) grantLines(w int) []string {
	w-- // the gutter
	switch {
	case !m.grantsLoaded:
		return []string{"reading…"}
	case m.gateDown && len(m.grants) == 0:
		return []string{"The gate is not reachable: its sign-ins cannot be read."}
	case len(m.grants) == 0:
		return []string{"No sign-ins."}
	}
	var out []string
	for _, g := range m.grants {
		hosts := strings.Join(g.RedirectHosts, ",")
		line := fmt.Sprintf("%-12s %-20s %-16s %-8s ends %s", ansi.Truncate(clean(g.User), 12, "…"),
			ansi.Truncate(clean(clientLabel(g)), 20, "…"), ansi.Truncate(clean(hosts), 16, "…"),
			ansi.Truncate(clean(g.Bundle), 8, "…"), day(g.ExpiresAt))
		line = ansi.Truncate(line, w, "…")
		out = append(out, line)
	}
	return out
}

func day(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02")
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04Z")
}

// detail is the line under the panes: more about what the cursor is on.
func (m *Model) detail() string {
	switch m.mode {
	case modeSignins, modeConfirmRevoke:
		if m.grant < len(m.grants) {
			g := m.grants[m.grant]
			return fmt.Sprintf("signed in %s · last refreshed %s · ends %s", stamp(g.CreatedAt), stamp(g.RefreshedAt), stamp(g.ExpiresAt))
		}
		return ""
	case modeAddUser, modeConfirmSave, modeMessage:
		return ""
	case modeNormal, modeConfirmRemove, modeConfirmQuit, modeBusy:
	}
	switch m.pane {
	case paneUsers:
		if u := m.ed.Cur.Users[m.currentUser()]; u != nil {
			return clean(u.Email) + " · access [" + clean(strings.Join(u.Access, ", ")) + "]"
		}
	case paneServers:
		s := m.currentServer()
		var in []string
		for _, b := range sortedKeys(m.ed.Cur.Bundles) {
			for _, x := range m.ed.Cur.Bundles[b] {
				if x == s {
					in = append(in, b)
				}
			}
		}
		switch {
		case s != "" && len(in) == 0:
			return clean(s) + " · in no bundle: ticking adds it to the bundle, for this user only"
		case s != "":
			return clean(s) + " · in " + clean(strings.Join(in, ", ")) + " · tools: " + clean(m.ed.Tools(m.currentUser(), s).String())
		}
	case paneTools:
		rows := m.toolRows()
		if m.tool < len(rows) {
			return clean(rows[m.tool].name) + ": " + cleanText(rows[m.tool].desc)
		}
	}
	return ""
}

func (m *Model) help() string {
	switch m.mode {
	case modeAddUser:
		return "tab next field · enter add · esc cancel"
	case modeConfirmSave, modeConfirmRemove, modeConfirmRevoke, modeConfirmQuit:
		return "y confirm · any other key cancels"
	case modeSignins:
		return "↑↓ move · x revoke · r refresh · esc back"
	case modeBusy:
		return "working…"
	case modeMessage:
		return "any key goes back"
	case modeNormal:
	}
	common := " · s save · g sign-ins · q quit"
	switch m.pane {
	case paneUsers:
		return "↑↓ move · tab pane · a add · x remove" + common
	case paneServers:
		return "↑↓ move · tab pane · space toggle" + common
	default:
		return "space toggle · a all · r read-only · n none · c clear · s save · g sign-ins · q"
	}
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
