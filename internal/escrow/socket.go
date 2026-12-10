package escrow

import (
	"context"
	"io/fs"
	"net"
	"strconv"

	"github.com/vsem-azamat/mcp-gate/internal/localsock"
)

// peerKey is the context key of a socket peer's credentials.
type peerKey struct{}

// sockPeer is the user of a unix socket peer; known is false when the system did not say.
// outsideGate is true only when the peer is known not to be the gate or one of its descendants.
type sockPeer struct {
	uid         int
	known       bool
	outsideGate bool
}

// ConnContext is an http.Server's ConnContext for the escrow socket: it records the peer's user
// ID, read from the kernel when the peer connected, in the context of the connection's
// requests, and whether the peer is outside the gate's process tree (see localsock.OutsideGateTree).
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	p := sockPeer{}
	if uc, ok := c.(*net.UnixConn); ok {
		if uid, pid, err := localsock.PeerCred(uc); err == nil {
			p = sockPeer{uid: uid, known: true, outsideGate: localsock.OutsideGateTree(pid)}
		}
	}
	return context.WithValue(ctx, peerKey{}, p)
}

// socketPeer returns the socket peer of a request, and false for a request that did not come
// through the escrow socket.
func socketPeer(ctx context.Context) (sockPeer, bool) {
	p, ok := ctx.Value(peerKey{}).(sockPeer)
	return p, ok
}

// String is the peer's client address in logs and in the failed-auth limit.
func (p sockPeer) String() string {
	if !p.known {
		return "unix:uid=unknown"
	}
	return "unix:uid=" + strconv.Itoa(p.uid)
}

// ListenSocket listens on the escrow socket at path with the given permission bits; see
// localsock.Listen.
func ListenSocket(ctx context.Context, path string, mode fs.FileMode) (net.Listener, error) {
	return localsock.Listen(ctx, path, mode, "escrow socket")
}

// OthersProcVisible reports whether the process-tree check of a keyless socket peer can place
// other users' processes; see localsock.OthersProcVisible.
func OthersProcVisible() bool { return localsock.OthersProcVisible() }
