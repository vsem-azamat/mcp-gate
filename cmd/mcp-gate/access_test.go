package main

import (
	"strings"
	"testing"
)

const remoteConfig = `version: 1
auth: {tokens: {laptop: secret-token}}
remote:
  url: https://mcp.example.com
  listen: {addr: 127.0.0.1:9091}
  login: {issuer: https://accounts.example.com, clientID: "${LOGIN_CLIENT_ID}"}
  clients: {redirectURIs: [https://chat.example.com/cb]}
  bundles:
    home: {servers: [lights]}
  users:
    owner: {email: owner@example.com, access: [home]}
servers:
  lights: {http: {url: https://lights.example.com/mcp}}
`

func TestAccessNeedsRemote(t *testing.T) {
	t.Parallel()
	path := writeFile(t, "gate.yaml", "version: 1\nauth: {tokens: {t: secret}}\nservers:\n  a:\n    http: {url: 'https://a.example.com/mcp'}\n")
	r := runCmd(t, env(nil), "access", "-config", path, "-state-dir", t.TempDir())
	if r.code != exitUsage || !strings.Contains(r.stderr, "no remote block") {
		t.Errorf("access without remote = %+v", r)
	}
	r = runCmd(t, env(nil), "access", "-config", path+".missing")
	if r.code != exitUsage {
		t.Errorf("access of a missing file = %+v", r)
	}
}

func TestCheckConfigData(t *testing.T) {
	t.Parallel()
	e := env(map[string]string{"LOGIN_CLIENT_ID": "client-1"})
	if _, err := checkConfigData([]byte(remoteConfig), e); err != nil {
		t.Errorf("valid config: %v", err)
	}
	bad := strings.Replace(remoteConfig, "owner@example.com", "owner at example", 1)
	_, err := checkConfigData([]byte(bad), e)
	if err == nil || !strings.Contains(err.Error(), "remote.users.owner.email") || strings.Contains(err.Error(), "owner at example") {
		t.Errorf("invalid address = %v", err)
	}
	if _, err := checkConfigData([]byte(remoteConfig), env(nil)); err == nil || !strings.Contains(err.Error(), "LOGIN_CLIENT_ID") {
		t.Errorf("unset variable = %v", err)
	}
}

func TestAccessDefaults(t *testing.T) {
	t.Parallel()
	e := env(map[string]string{"CONFIGURATION_DIRECTORY": "/etc/x", "STATE_DIRECTORY": "/var/lib/x"})
	if got := defaultConfigPath(e); got != "/etc/x/gate.yaml" {
		t.Errorf("config = %s", got)
	}
	if got := defaultAccessStateDir(e); got != "/var/lib/x" {
		t.Errorf("state dir = %s", got)
	}
	e = env(map[string]string{"HOME": "/home/u"})
	if got := defaultConfigPath(e); got != "/home/u/.config/mcp-gate/gate.yaml" && got != "/etc/mcp-gate/gate.yaml" {
		t.Errorf("config = %s", got)
	}
	if got := defaultAccessStateDir(e); got != "/home/u/.local/state/mcp-gate" && got != "/var/lib/mcp-gate" {
		t.Errorf("state dir = %s", got)
	}
}
