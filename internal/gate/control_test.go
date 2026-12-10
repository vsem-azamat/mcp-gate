package gate_test

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vsem-azamat/mcp-gate/internal/control"
	"github.com/vsem-azamat/mcp-gate/internal/gate"
)

// shortStateDir returns a state directory whose control socket path fits the socket path limit.
func shortStateDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gst") //nolint:usetesting // t.TempDir can exceed the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestControlSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the process tree is checked on Linux only")
	}
	state := shortStateDir(t)
	rg := startRemote(t, "", "", gateOpts{stateDir: state})
	path := filepath.Join(state, control.SocketName)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("control socket: %v", err)
	}
	if fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o600 {
		t.Errorf("control socket mode = %v, want a socket with 0600", fi.Mode())
	}
	// The test process is the gate, so its requests come from inside the gate's tree, as a
	// stdio server's would.
	if _, err := control.NewClient(path).Grants(t.Context()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a peer in the gate's tree = %v, want refused", err)
	}
	rg.stop()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the control socket is left after shutdown: %v", err)
	}
}

func TestControlRevokeAndTools(t *testing.T) {
	rg := startRemote(t, "", "", gateOpts{})
	b := gate.ControlBackend(rg.g)
	guestClient, guest := rg.signIn(t, "home", guestAccount)
	_, owner := rg.signIn(t, "home", ownerAccount)

	grants := b.Grants()
	if len(grants) != 2 {
		t.Fatalf("grants = %+v", grants)
	}
	var id string
	for _, g := range grants {
		if g.User == "guest" {
			id = g.ID
			if g.Bundle != "home" || len(g.ID) != 16 || g.ExpiresAt.IsZero() {
				t.Errorf("guest's grant = %+v", g)
			}
		}
	}
	if b.Revoke("ffffffffffffffff") {
		t.Error("an unknown grant was revoked")
	}
	if !b.Revoke(id) {
		t.Fatal("guest's grant was not revoked")
	}
	if status, _ := rg.remoteGet(t, http.MethodPost, "/home/mcp", "Bearer "+str(t, guest, "access_token"), ""); status != http.StatusUnauthorized {
		t.Errorf("guest's access token after the revocation: %d", status)
	}
	if status, out := rg.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(t, guest, "refresh_token")}, "client_id": {guestClient}}); status != http.StatusBadRequest {
		t.Errorf("guest's refresh after the revocation: %d %v", status, out)
	}
	if _, err := rg.connectRemote(t, "home", str(t, owner, "access_token")); err != nil {
		t.Errorf("owner after guest's revocation: %v", err)
	}
	if got := b.Grants(); len(got) != 1 || got[0].User != "owner" {
		t.Errorf("grants after the revocation = %+v", got)
	}

	tools := b.Tools()
	if tools["lights"].State != "ready" || len(tools["lights"].Tools) == 0 {
		t.Errorf("tools of lights = %+v", tools["lights"])
	}
	if _, err := b.Check([]byte("version: 1\n")); err == nil {
		t.Error("a gate without CheckConfig checked a file")
	}
}
