package access

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// blockBundle is a config whose only bundle lists its servers in block style, with comments,
// and that defines servers in no bundle.
const blockBundle = `version: 1

auth:
  tokens: {laptop: "${GATE_TOKEN}"}

remote:
  url: https://mcp.example.com
  listen: {addr: 127.0.0.1:9091}
  login:
    issuer: https://accounts.example.com
    clientID: "${LOGIN_CLIENT_ID}"
  clients:
    redirectURIs: [https://chat.example.com/oauth/callback]
  bundles:
    all:
      servers:
        - bills    # money
        - lights   # the lamps
  users:
    guest:
      email: guest@example.com
      access: [all]
    owner:
      email: owner@example.com
      access: [lights]   # only the lamps

servers:
  lights:
    http: {url: https://lights.example.com/mcp}
  bills:
    http: {url: https://bills.example.com/mcp}
  notes:
    http: {url: https://notes.example.com/mcp}
  open:
    http: {url: https://open.example.com/mcp}
    auth: {public: true}
  a__b:
    http: {url: https://ab.example.com/mcp}
`

func TestOutsideServers(t *testing.T) {
	t.Parallel()
	st, err := ReadState([]byte(blockBundle))
	if err != nil {
		t.Fatal(err)
	}
	if got := st.OutsideServers(); !slices.Equal(got, []string{"notes"}) {
		t.Errorf("servers outside the bundles = %v, want [notes]", got)
	}
}

func TestTickServerOutsideBundle(t *testing.T) {
	t.Parallel()
	var cur *State
	out := edit(t, blockBundle, func(e *Editor) {
		if err := e.SetReach("owner", "notes", true); err != nil {
			t.Fatal(err)
		}
		cur = e.Cur
	})
	if !cur.Reaches("owner", "notes") || cur.Reaches("guest", "notes") {
		t.Error("only owner should reach notes")
	}
	for _, srv := range []string{"bills", "lights"} {
		if !cur.Reaches("guest", srv) {
			t.Errorf("guest no longer reaches %s", srv)
		}
	}
	want := strings.NewReplacer(
		"        - lights   # the lamps\n", "        - lights   # the lamps\n        - notes\n",
		"      access: [all]\n", "      access: [bills, lights]\n",
		"      access: [lights]   # only the lamps\n", "      access: [lights, notes] # only the lamps\n",
	).Replace(blockBundle)
	if out != want {
		t.Errorf("result:\n%s\nwant:\n%s", out, want)
	}
}

func TestUntickServerAddedToBundle(t *testing.T) {
	t.Parallel()
	out := edit(t, blockBundle, func(e *Editor) {
		_ = e.SetReach("owner", "notes", true)
		_ = e.SetReach("guest", "notes", true)
		_ = e.SetReach("owner", "notes", false)
		_ = e.SetReach("guest", "notes", false)
	})
	if out != blockBundle {
		t.Errorf("ticking and unticking notes changed the file:\n%s", out)
	}
}

func TestFlowBundleGetsServer(t *testing.T) {
	t.Parallel()
	doc := strings.Replace(commented, "  bills:\n    http: {url: https://bills.example.com/mcp}\n",
		"  bills:\n    http: {url: https://bills.example.com/mcp}\n  notes:\n    http: {url: https://notes.example.com/mcp}\n", 1)
	out := edit(t, doc, func(e *Editor) {
		if err := e.SetReach("friend", "notes", true); err != nil {
			t.Fatal(err)
		}
	})
	for _, want := range []string{
		"    all: {servers: [lights, bills, shop, notes]} # everything\n",
		"      access: [bills, lights, shop] # all of it\n",
		"    friend: {email: friend@example.com, access: [lights, notes]}\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the result lacks %q:\n%s", want, out)
		}
	}
}

func TestOutsideServerRefused(t *testing.T) {
	t.Parallel()
	several := strings.Replace(blockBundle, "  users:\n", "    more:\n      servers: [bills]\n  users:\n", 1)
	locked := strings.Replace(blockBundle, "      access: [all]\n", "      access: [all, \"${EXTRA}\"]\n", 1)
	for name, doc := range map[string]string{"several bundles": several, "locked user": locked} {
		st, err := ReadState([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		e := NewEditor(st)
		if err := e.SetReach("owner", "notes", true); !errors.Is(err, ErrBundleByHand) {
			t.Errorf("%s: ticking notes = %v, want ErrBundleByHand", name, err)
		}
		if e.Dirty() {
			t.Errorf("%s: a refused tick changed the state", name)
		}
	}
}

func TestChangesNameBundle(t *testing.T) {
	t.Parallel()
	st, _ := ReadState([]byte(blockBundle))
	e := NewEditor(st)
	_ = e.SetReach("owner", "notes", true)
	var b strings.Builder
	for _, c := range Changes(e.Orig, e.Cur) {
		b.WriteString(c.User + ": " + c.Text + "\n")
	}
	want := "bundle all: add notes, reached by owner\nguest: access [all] -> [bills, lights]\nowner: access [lights] -> [lights, notes]\n"
	if b.String() != want {
		t.Errorf("changes:\n%s\nwant:\n%s", b.String(), want)
	}
}

// refused checks that ticking server for user is refused and leaves the editor as it was.
func refused(t *testing.T, doc, user, server string, want error) {
	t.Helper()
	st, err := ReadState([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEditor(st)
	if err := e.SetReach(user, server, true); !errors.Is(err, want) {
		t.Errorf("ticking %s for %s = %v, want %v", server, user, err, want)
	}
	if e.Dirty() || !slices.Equal(e.Cur.Bundles["all"], e.Orig.Bundles["all"]) {
		t.Errorf("a refused tick changed the state: %+v", Changes(e.Orig, e.Cur))
	}
}

func TestOtherUserNamingTheServer(t *testing.T) {
	t.Parallel()
	direct := strings.Replace(blockBundle, "  users:\n", "  users:\n    eve:\n      email: eve@example.com\n      access: [lights, notes]\n", 1)
	refused(t, direct, "owner", "notes", ErrBundleByHand)
	locked := direct + "policies:\n  eve:\n    servers:\n      lights: {tools: {allow: [\"${T}\"]}}\n"
	refused(t, locked, "owner", "notes", ErrBundleByHand)
}

func TestUserReachingNoBundleServer(t *testing.T) {
	t.Parallel()
	// eve reaches only a server outside the bundles, which validation only warns about.
	doc := strings.Replace(blockBundle, "  users:\n", "  users:\n    eve:\n      email: eve@example.com\n      access: [open]\n", 1)
	var cur *State
	edit(t, doc, func(e *Editor) {
		if err := e.SetReach("owner", "bills", true); err != nil {
			t.Fatalf("ticking bills for owner = %v", err)
		}
		if err := e.SetReach("owner", "notes", true); err != nil {
			t.Fatalf("ticking notes for owner = %v", err)
		}
		cur = e.Cur
	})
	if got := cur.Users["eve"].Access; !slices.Equal(got, []string{"open"}) {
		t.Errorf("eve's access = %v, want [open]", got)
	}
}
