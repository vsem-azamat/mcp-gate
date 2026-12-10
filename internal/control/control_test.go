package control

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vsem-azamat/mcp-gate/internal/localsock"
)

type fakeBackend struct {
	mu      sync.Mutex
	revoked []string
	checked []byte
	reloads int
}

func (f *fakeBackend) Tools() map[string]ServerTools {
	ro := true
	return map[string]ServerTools{"lights": {State: "ready", Tools: []Tool{{Name: "status", ReadOnly: &ro}, {Name: "scan"}}}}
}

func (f *fakeBackend) Grants() []Grant {
	return []Grant{{ID: "0123456789abcdef", User: "guest", Bundle: "home", ClientName: "Chat"}}
}

func (f *fakeBackend) Revoke(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, id)
	return id == "0123456789abcdef"
}

func (f *fakeBackend) Check(data []byte) ([]string, error) {
	f.mu.Lock()
	f.checked = data
	f.mu.Unlock()
	if strings.Contains(string(data), "bad") {
		return nil, errors.New("remote.users.guest.email: must be a plain email address")
	}
	return []string{"a warning"}, nil
}

func (f *fakeBackend) ConfigPath() string { return "/etc/mcp-gate/gate.yaml" }

func (f *fakeBackend) Reload(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloads++
	if f.reloads > 1 {
		return errors.New("the config does not load")
	}
	return nil
}

// serve serves the handler on a socket in a short directory and returns a client of it.
func serve(t *testing.T, b Backend, opts Options) *Client {
	t.Helper()
	dir, err := os.MkdirTemp("", "ctl") //nolint:usetesting // t.TempDir can exceed the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, SocketName)
	ln, err := localsock.Listen(t.Context(), path, 0o600, "control socket")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: Handler(b, opts), ConnContext: ConnContext(opts), ReadHeaderTimeout: time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, want 0600", fi.Mode().Perm())
	}
	return NewClient(path)
}

func outsideAlways(int) bool { return true }

func TestRequests(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no peer credentials on this system")
	}
	b := &fakeBackend{}
	c := serve(t, b, Options{Outside: outsideAlways})
	ctx := t.Context()

	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lt := tools["lights"].Tools
	if len(lt) != 2 || lt[0].ReadOnly == nil || !*lt[0].ReadOnly || lt[1].ReadOnly != nil {
		t.Errorf("tools = %+v", lt)
	}
	grants, err := c.Grants(ctx)
	if err != nil || len(grants) != 1 || grants[0].User != "guest" {
		t.Errorf("grants = %+v, %v", grants, err)
	}
	if err := c.Revoke(ctx, "0123456789abcdef"); err != nil {
		t.Errorf("revoke: %v", err)
	}
	if err := c.Revoke(ctx, "ffffffffffffffff"); err == nil || !strings.Contains(err.Error(), "no such sign-in") {
		t.Errorf("revoke of an unknown grant: %v", err)
	}
	if w, err := c.Check(ctx, []byte("version: 1\n")); err != nil || len(w) != 1 {
		t.Errorf("check = %v, %v", w, err)
	}
	var re *RemoteError
	if _, err := c.Check(ctx, []byte("bad")); !errors.As(err, &re) || !strings.Contains(re.Msg, "email") {
		t.Errorf("check of a bad file = %v", err)
	}
	if cfg, err := c.Reload(ctx); err != nil || cfg != "/etc/mcp-gate/gate.yaml" {
		t.Errorf("reload: %s, %v", cfg, err)
	}
	if _, err := c.Reload(ctx); !errors.As(err, &re) || re.Msg != "the config does not load" {
		t.Errorf("failing reload = %v", err)
	}
	if _, err := c.Check(ctx, make([]byte, maxBodyBytes+1)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a body over the limit = %v", err)
	}
}

func TestPeerInGateTreeRefused(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("the process tree is checked on Linux only")
	}
	// The test process is the "gate" here, so with the real tree check it is inside the tree,
	// as a stdio server would be.
	b := &fakeBackend{}
	c := serve(t, b, Options{})
	_, err := c.Grants(t.Context())
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a peer in the gate's tree = %v, want refused", err)
	}
	if err := c.Revoke(t.Context(), "0123456789abcdef"); err == nil {
		t.Fatal("revoke from inside the tree succeeded")
	}
	if len(b.revoked) != 0 {
		t.Errorf("the backend was asked to revoke %v", b.revoked)
	}
}

func TestAuthorized(t *testing.T) {
	t.Parallel()
	in := func(int) bool { return false }
	for _, tc := range []struct {
		name    string
		p       Peer
		self    int
		outside func(int) bool
		want    bool
	}{
		{"unknown peer", Peer{}, 1000, outsideAlways, false},
		{"gate's user outside the tree", Peer{UID: 1000, Known: true}, 1000, outsideAlways, true},
		{"gate's user inside the tree", Peer{UID: 1000, Known: true}, 1000, in, false},
		{"another user", Peer{UID: 1001, Known: true}, 1000, outsideAlways, false},
		{"root, gate not root", Peer{UID: 0, Known: true}, 1000, in, true},
		{"root, gate root, inside", Peer{UID: 0, Known: true}, 0, in, false},
		{"root, gate root, outside", Peer{UID: 0, Known: true}, 0, outsideAlways, true},
	} {
		if got := Authorized(tc.p, tc.self, tc.outside); got != tc.want {
			t.Errorf("%s: Authorized = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestUnreachable(t *testing.T) {
	t.Parallel()
	c := NewClient(filepath.Join(t.TempDir(), SocketName))
	if _, err := c.Tools(t.Context()); !errors.Is(err, ErrUnreachable) {
		t.Errorf("no socket = %v, want ErrUnreachable", err)
	}
}

func TestUnknownPath(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no peer credentials on this system")
	}
	c := serve(t, &fakeBackend{}, Options{Outside: outsideAlways})
	var out Result
	if err := c.do(t.Context(), http.MethodGet, "/v1/nope", nil, time.Second, &out); err == nil {
		t.Error("an unknown path was served")
	}
	if err := c.do(t.Context(), http.MethodGet, PathReload, nil, time.Second, &out); err == nil {
		t.Error("GET of the reload was served")
	}
}
