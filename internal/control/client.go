package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// maxResponseBytes bounds an answer the client reads.
const maxResponseBytes = 64 << 20

// requestTimeout bounds a request but a reload, which waits for the servers it restarts.
const (
	requestTimeout = 30 * time.Second
	reloadTimeout  = 15 * time.Minute
)

// ErrUnreachable is returned when nothing answers on the socket.
var ErrUnreachable = errors.New("the gate is not reachable on its control socket")

// ErrNoAnswer is returned when the gate took a request but its answer did not arrive, so its
// outcome is not known.
var ErrNoAnswer = errors.New("the gate did not answer")

// Client talks to the control socket at a path.
type Client struct {
	path string
	http *http.Client
}

// NewClient returns a client of the socket at path. It connects on each request.
func NewClient(path string) *Client {
	var d net.Dialer
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", path)
		},
		DisableKeepAlives: true,
	}
	return &Client{path: path, http: &http.Client{Transport: tr}}
}

// Path is the socket's path.
func (c *Client) Path() string { return c.path }

// Tools asks for the tools every enabled server lists.
func (c *Client) Tools(ctx context.Context) (map[string]ServerTools, error) {
	var out ToolsResponse
	if err := c.do(ctx, http.MethodGet, PathTools, nil, requestTimeout, &out); err != nil {
		return nil, err
	}
	return out.Servers, nil
}

// Grants asks for the remote sign-ins.
func (c *Client) Grants(ctx context.Context) ([]Grant, error) {
	var out GrantsResponse
	if err := c.do(ctx, http.MethodGet, PathGrants, nil, requestTimeout, &out); err != nil {
		return nil, err
	}
	return out.Grants, nil
}

// Revoke ends a sign-in.
func (c *Client) Revoke(ctx context.Context, id string) error {
	body, err := json.Marshal(RevokeRequest{ID: id})
	if err != nil {
		return err
	}
	var out Result
	return c.do(ctx, http.MethodPost, PathRevoke, body, requestTimeout, &out)
}

// Check checks a config file with the gate's environment. A file that fails the check is
// returned as an error.
func (c *Client) Check(ctx context.Context, data []byte) (warnings []string, err error) {
	var out Result
	if err := c.do(ctx, http.MethodPost, PathCheck, data, requestTimeout, &out); err != nil {
		return nil, err
	}
	if !out.OK {
		return nil, &RemoteError{Msg: out.Error}
	}
	return out.Warnings, nil
}

// Reload reloads the gate's config file and returns its path and the reload's error.
func (c *Client) Reload(ctx context.Context) (string, error) {
	var out Result
	if err := c.do(ctx, http.MethodPost, PathReload, nil, reloadTimeout, &out); err != nil {
		return "", err
	}
	if !out.OK {
		return out.Config, &RemoteError{Msg: out.Error}
	}
	return out.Config, nil
}

// RemoteError is an error the gate answered with.
type RemoteError struct{ Msg string }

func (e *RemoteError) Error() string { return e.Msg }

func (c *Client) do(ctx context.Context, method, path string, body []byte, timeout time.Duration, out any) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://mcp-gate"+path, rd)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			return ErrUnreachable
		}
		return fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return errors.New("the control socket refused this process: run as the gate's user, outside the gate's own processes")
	default:
		var r Result
		if json.Unmarshal(data, &r) == nil && r.Error != "" {
			return &RemoteError{Msg: r.Error}
		}
		return fmt.Errorf("control socket: %s", resp.Status)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("control socket: unexpected answer: %w", err)
	}
	return nil
}
