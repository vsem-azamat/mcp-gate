package gate

import "github.com/vsem-azamat/mcp-gate/internal/control"

// ControlBackend is what the control socket asks of g; the socket itself serves only peers
// outside the gate's process tree, which a test is not.
func ControlBackend(g *Gate) control.Backend { return controlBackend{g} }
