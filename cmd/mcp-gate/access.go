package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/vsem-azamat/mcp-gate/internal/access"
	"github.com/vsem-azamat/mcp-gate/internal/accesstui"
	"github.com/vsem-azamat/mcp-gate/internal/control"
)

const accessUsage = `Usage: mcp-gate access [flags]

Opens a terminal UI to manage the remote users of a config: who may sign in, the servers each
reaches and the tools each may call there, and the sign-ins the gate holds. A save writes the
config file (keeping its comments and layout, with a backup) after checking it, and reloads the
running gate through its control socket, so changes apply at once. Run it on the gate's host as
the gate's user, or as root for a system service.

Exit status: 0 when the UI ends, 2 when the config cannot be opened.

Flags:
`

// accessBackend is what the access UI does outside the process: the control socket, the local
// check when the gate is not reachable, and the config file.
type accessBackend struct {
	client *control.Client
	env    lookupEnv
	path   string // the config file
}

func (b accessBackend) Tools(ctx context.Context) (map[string]control.ServerTools, error) {
	return b.client.Tools(ctx)
}

func (b accessBackend) Grants(ctx context.Context) ([]control.Grant, error) {
	return b.client.Grants(ctx)
}

func (b accessBackend) Revoke(ctx context.Context, id string) error {
	return b.client.Revoke(ctx, id)
}

// Check checks through the gate, with its environment; without a gate, with this process's.
func (b accessBackend) Check(ctx context.Context, data []byte) ([]string, error) {
	w, err := b.client.Check(ctx, data)
	if errors.Is(err, control.ErrUnreachable) {
		return checkConfigData(data, b.env)
	}
	return w, err
}

// Reload reloads the gate, and fails when the gate serves another file than the one edited.
func (b accessBackend) Reload(ctx context.Context) error {
	served, err := b.client.Reload(ctx)
	if err != nil {
		return err
	}
	if served == "" {
		// A gate older than the control socket's config field: it reloaded its own file.
		return nil
	}
	if !sameFile(served, b.path) {
		return fmt.Errorf("the gate serves %s, not %s; nothing it serves changed", served, b.path)
	}
	return nil
}

// sameFile reports whether two paths name the same file.
func sameFile(a, b string) bool {
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

func (b accessBackend) Save(old, data []byte) (*access.Saved, error) {
	return access.Save(b.path, old, data, time.Now())
}

func (b accessBackend) Restore(s *access.Saved, data, old []byte) error {
	return access.Restore(s, data, old)
}

// defaultConfigPath is where the shipped systemd units keep the config: the system service's for
// root, the user service's for others.
func defaultConfigPath(env lookupEnv) string {
	if v, ok := env("CONFIGURATION_DIRECTORY"); ok && v != "" {
		v, _, _ = strings.Cut(v, ":")
		return filepath.Join(v, "gate.yaml")
	}
	if os.Geteuid() == 0 {
		return "/etc/mcp-gate/gate.yaml"
	}
	if v, ok := env("XDG_CONFIG_HOME"); ok && filepath.IsAbs(v) {
		return filepath.Join(v, "mcp-gate", "gate.yaml")
	}
	if home, ok := env("HOME"); ok && home != "" {
		return filepath.Join(home, ".config", "mcp-gate", "gate.yaml")
	}
	return ""
}

// defaultAccessStateDir is the state directory of the shipped systemd units, as
// defaultConfigPath.
func defaultAccessStateDir(env lookupEnv) string {
	if v := defaultStateDir(env); v != "" {
		return v
	}
	if os.Geteuid() == 0 {
		return "/var/lib/mcp-gate"
	}
	if v, ok := env("XDG_STATE_HOME"); ok && filepath.IsAbs(v) {
		return filepath.Join(v, "mcp-gate")
	}
	if home, ok := env("HOME"); ok && home != "" {
		return filepath.Join(home, ".local", "state", "mcp-gate")
	}
	return ""
}

func runAccess(ctx context.Context, args []string, env lookupEnv, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("access", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = io.WriteString(fs.Output(), accessUsage)
		fs.PrintDefaults()
	}
	cfgPath := fs.String("config", defaultConfigPath(env), "the config file the gate serves")
	stateDir := fs.String("state-dir", defaultAccessStateDir(env), "the gate's state directory, which holds its control socket")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 || *cfgPath == "" {
		_, _ = fmt.Fprintln(stderr, "mcp-gate access: name the config file with -config")
		return exitUsage
	}
	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mcp-gate access: %v\n", err)
		return exitUsage
	}
	st, err := access.ReadState(data)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mcp-gate access: %s: %v\n", *cfgPath, err)
		return exitUsage
	}
	b := accessBackend{client: control.NewClient(filepath.Join(*stateDir, control.SocketName)), env: env, path: *cfgPath}
	m := accesstui.New(ctx, *cfgPath, data, st, b)
	p := tea.NewProgram(m, tea.WithContext(ctx), tea.WithInput(stdin), tea.WithOutput(stdout))
	if _, err := p.Run(); err != nil && !errors.Is(err, tea.ErrProgramKilled) {
		_, _ = fmt.Fprintf(stderr, "mcp-gate access: %v\n", err)
		return exitTrouble
	}
	return exitOK
}
