package config

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// Remote access defaults.
const (
	DefaultRemoteAccessTTL  = time.Hour
	DefaultRemoteRefreshTTL = 30 * 24 * time.Hour
	// MaxRemoteAccessTTL bounds how long a token stays good after its user loses access in a
	// way no reload tells the gate, such as an account the provider closed.
	MaxRemoteAccessTTL = 24 * time.Hour
)

// DefaultRemoteLoginScopes are the scopes asked of the login provider: enough for the email
// address and whether it is verified.
var DefaultRemoteLoginScopes = []string{"openid", "email"}

// Remote configures the remote listener: bundles of servers served to OAuth clients whose users
// sign in with an external OpenID Connect provider.
type Remote struct {
	// URL is the public base URL of the remote listener: the OAuth issuer, and the base of
	// every bundle's URL. https, without a path, query or fragment.
	URL    string       `yaml:"url"`
	Listen RemoteListen `yaml:"listen"`
	Login  RemoteLogin  `yaml:"login"`
	// Clients says which OAuth clients may ask for tokens.
	Clients RemoteClients `yaml:"clients"`
	Tokens  RemoteTokens  `yaml:"tokens,omitempty"`
	// Bundles are the routes /<bundle>/mcp, by name.
	Bundles map[string]*Bundle `yaml:"bundles"`
	// Users are the people who may sign in, by name. The name is the principal of their calls
	// and the key of their token policies.
	Users map[string]*RemoteUser `yaml:"users"`
}

// RemoteListen is the listener of the remote routes. It sits behind a reverse proxy that ends
// TLS for Remote.URL.
type RemoteListen struct {
	Addr string `yaml:"addr"`
	// TrustedProxies are the proxies whose X-Forwarded-For is believed for the rate limits and
	// their warnings.
	TrustedProxies []string `yaml:"trustedProxies"`
}

// RemoteLogin is the OpenID Connect provider people sign in with.
type RemoteLogin struct {
	// Issuer is the provider's issuer URL; its metadata is found by OpenID Connect discovery.
	Issuer       string   `yaml:"issuer"`
	ClientID     string   `yaml:"clientID"`
	ClientSecret string   `yaml:"clientSecret,omitempty"`
	Scopes       []string `yaml:"scopes,omitempty"`
	// AuthoritativeDomains are the email domains whose addresses belong to the provider's own
	// accounts, such as gmail.com at Google: there a verified address is the account's, so a
	// user without subject is bound to the account of its first sign-in. A user elsewhere needs
	// subject, since the provider may vouch for an address a former owner still has.
	AuthoritativeDomains []string `yaml:"authoritativeDomains,omitempty"`
}

// RemoteClients restricts the OAuth clients.
type RemoteClients struct {
	// RedirectURIs are the only redirect URIs a client may use, compared exactly.
	RedirectURIs []string `yaml:"redirectURIs"`
	// MetadataDocumentHosts are the hosts whose https URLs are taken as client ID metadata
	// documents; none turns them off.
	MetadataDocumentHosts []string `yaml:"metadataDocumentHosts,omitempty"`
	// DynamicRegistration serves /oauth/register; on by default.
	DynamicRegistration *bool `yaml:"dynamicRegistration,omitempty"`
}

// RemoteTokens are the lifetimes of the tokens the gate issues.
type RemoteTokens struct {
	AccessTTL  *Duration `yaml:"accessTTL,omitempty"`
	RefreshTTL *Duration `yaml:"refreshTTL,omitempty"`
}

// Bundle is a set of servers served together at /<bundle>/mcp.
type Bundle struct {
	Servers []string `yaml:"servers"`
}

// RemoteUser is a person who may sign in.
type RemoteUser struct {
	// Email is the address the provider must report as verified.
	Email string `yaml:"email"`
	// Subject, when set, is the provider's stable ID of the account; without it the first
	// sign-in records it.
	Subject string `yaml:"subject,omitempty"`
	// Access names the bundles and servers the user may reach.
	Access []string `yaml:"access"`
}

// NormalEmail returns an address in the form users are matched by: ASCII only, lower case. An
// address with other characters is refused, since case folding beyond ASCII would match
// look-alike letters.
func NormalEmail(addr string) (string, bool) {
	if addr == "" || strings.ContainsFunc(addr, func(r rune) bool { return r > 0x7e || r <= ' ' }) {
		return "", false
	}
	return strings.ToLower(addr), true
}

// RemoteUserByEmail returns the user whose address is email, in NormalEmail form; "" for none.
func (r *Remote) RemoteUserByEmail(email string) string {
	for name, u := range r.Users {
		if u != nil && strings.ToLower(u.Email) == email {
			return name
		}
	}
	return ""
}

// AuthoritativeEmail reports whether an address, in NormalEmail form, is in one of
// login.authoritativeDomains.
func (r *Remote) AuthoritativeEmail(email string) bool {
	_, domain, ok := strings.Cut(email, "@")
	return ok && slices.Contains(r.Login.AuthoritativeDomains, domain)
}

// RemoteBundles returns the bundle names, sorted; nil when remote is off.
func (c *Config) RemoteBundles() []string {
	if c.Remote == nil {
		return nil
	}
	out := make([]string, 0, len(c.Remote.Bundles))
	for name := range c.Remote.Bundles {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// RemoteBundleServers returns the enabled servers of a bundle, sorted.
func (c *Config) RemoteBundleServers(bundle string) []string {
	if c.Remote == nil || c.Remote.Bundles[bundle] == nil {
		return nil
	}
	var out []string
	for _, name := range c.Remote.Bundles[bundle].Servers {
		if s := c.Servers[name]; s != nil && !s.Disabled && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// RemoteReach returns the enabled servers of a bundle that a user may reach, sorted; empty when
// the user or the bundle is unknown.
func (c *Config) RemoteReach(user, bundle string) []string {
	if c.Remote == nil || c.Remote.Users[user] == nil {
		return nil
	}
	granted := map[string]bool{}
	for _, a := range c.Remote.Users[user].Access {
		if b := c.Remote.Bundles[a]; b != nil {
			for _, s := range b.Servers {
				granted[s] = true
			}
			continue
		}
		granted[a] = true
	}
	var out []string
	for _, s := range c.RemoteBundleServers(bundle) {
		if granted[s] {
			out = append(out, s)
		}
	}
	return out
}

// RemoteAccessTTL returns the lifetime of an access token.
func (r *Remote) RemoteAccessTTL() time.Duration { return r.Tokens.AccessTTL.D() }

// RemoteRefreshTTL returns the lifetime of a refresh token.
func (r *Remote) RemoteRefreshTTL() time.Duration { return r.Tokens.RefreshTTL.D() }

// DynamicRegistrationOn reports whether /oauth/register is served.
func (r *Remote) DynamicRegistrationOn() bool {
	return r.Clients.DynamicRegistration == nil || *r.Clients.DynamicRegistration
}

func (r *Remote) applyDefaults() {
	if r.Listen.TrustedProxies == nil {
		r.Listen.TrustedProxies = append([]string(nil), DefaultTrustedProxies...)
	}
	if r.Login.Scopes == nil {
		r.Login.Scopes = append([]string(nil), DefaultRemoteLoginScopes...)
	}
	if r.Tokens.AccessTTL == nil {
		v := Duration(DefaultRemoteAccessTTL)
		r.Tokens.AccessTTL = &v
	}
	if r.Tokens.RefreshTTL == nil {
		v := Duration(DefaultRemoteRefreshTTL)
		r.Tokens.RefreshTTL = &v
	}
	r.URL = strings.TrimSuffix(r.URL, "/")
}

// validateRemote checks the remote block; it runs after the servers and tokens are checked.
func (c *Config) validateRemote(add func(path, format string, args ...any)) {
	r := c.Remote
	if r == nil {
		return
	}
	if err := checkRemoteURL(r.URL); err != nil {
		add("remote.url", "%s", err.Error())
	}
	if _, port, err := net.SplitHostPort(r.Listen.Addr); err != nil || port == "" {
		add("remote.listen.addr", "must be host:port, such as 127.0.0.1:9091")
	} else if main := cmp.Or(c.Listen.Addr, DefaultListenAddr); sameSocket(r.Listen.Addr, main) || c.Metrics.Addr != "" && sameSocket(r.Listen.Addr, c.Metrics.Addr) {
		add("remote.listen.addr", "must differ from listen.addr and metrics.addr")
	}
	for i, p := range r.Listen.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			add(fmt.Sprintf("remote.listen.trustedProxies[%d]", i), "must be a CIDR, such as 127.0.0.1/32")
		}
	}
	if err := CheckURL(r.Login.Issuer); err != nil {
		add("remote.login.issuer", "%s", err.Error())
	} else if !SecureURL(r.Login.Issuer) {
		add("remote.login.issuer", "must be https, or http on a loopback address")
	}
	if r.Login.ClientID == "" {
		add("remote.login.clientID", "is required: the client the provider registered for this gate")
	}
	if r.Login.Scopes != nil && !slices.Contains(r.Login.Scopes, "openid") {
		add("remote.login.scopes", "must include openid")
	}
	for i, d := range r.Login.AuthoritativeDomains {
		if d == "" || d != strings.ToLower(d) || strings.ContainsAny(d, "@/: ") || strings.ContainsFunc(d, func(r rune) bool { return r > 0x7e }) {
			add(fmt.Sprintf("remote.login.authoritativeDomains[%d]", i), "must be a lower-case ASCII domain name, such as gmail.com")
		}
	}
	c.validateRemoteClients(add)
	if t := r.Tokens.AccessTTL; t != nil && (t.D() <= 0 || t.D() > MaxRemoteAccessTTL) {
		add("remote.tokens.accessTTL", "must be positive and at most %s", FormatDuration(MaxRemoteAccessTTL))
	}
	if t := r.Tokens.RefreshTTL; t != nil && t.D() <= 0 {
		add("remote.tokens.refreshTTL", "must be positive")
	}
	c.validateBundles(add)
	c.validateRemoteUsers(add)
}

func (c *Config) validateRemoteClients(add func(path, format string, args ...any)) {
	cl := c.Remote.Clients
	if len(cl.RedirectURIs) == 0 {
		add("remote.clients.redirectURIs", "must name at least one redirect URI, such as the callback of a hosted client")
	}
	seen := map[string]bool{}
	for i, u := range cl.RedirectURIs {
		p := fmt.Sprintf("remote.clients.redirectURIs[%d]", i)
		switch {
		case CheckURL(u) != nil:
			add(p, "must be an absolute http or https URL without user information or a fragment")
		case !SecureURL(u):
			add(p, "must be https, or http on a loopback address")
		case seen[u]:
			add(p, "is listed twice")
		}
		seen[u] = true
	}
	for i, h := range cl.MetadataDocumentHosts {
		if h == "" || strings.ContainsAny(h, "/:@ \t") || h != strings.ToLower(h) {
			add(fmt.Sprintf("remote.clients.metadataDocumentHosts[%d]", i), "must be a lower-case host name without a port")
		}
	}
}

func (c *Config) validateBundles(add func(path, format string, args ...any)) {
	r := c.Remote
	if len(r.Bundles) == 0 {
		add("remote.bundles", "must name at least one bundle")
	}
	for _, name := range c.RemoteBundles() {
		path := "remote.bundles." + name
		if !ServerNameRE.MatchString(name) {
			add(path, "bundle names are lower-case letters, digits, '.', '_' and '-', start with a letter or digit and are at most 63 characters")
		}
		if c.Servers[name] != nil {
			add(path, "has the name of a server; bundle and server names are used together in remote.users.*.access")
		}
		b := r.Bundles[name]
		if b == nil || len(b.Servers) == 0 {
			add(path+".servers", "must name at least one server")
			continue
		}
		seen := map[string]bool{}
		for i, s := range b.Servers {
			p := fmt.Sprintf("%s.servers[%d]", path, i)
			switch {
			case c.Servers[s] == nil:
				add(p, "is not a server in servers")
			case seen[s]:
				add(p, "is listed twice")
			case BundleServerName(s) != "":
				add(p, "%s", BundleServerName(s))
			case c.Servers[s].Auth.Public:
				add(p, "the server is public; serve it on its own route instead of to signed-in users")
			}
			seen[s] = true
		}
		if len(c.RemoteBundleServers(name)) == 0 {
			c.warn(path, "every server of the bundle is disabled, so it serves nothing")
		}
	}
}

// BundleServerName returns why a server of this name cannot be in a bundle, "" when it can: the
// aggregate catalog prefixes its tool names with it.
func BundleServerName(s string) string {
	switch {
	case strings.Contains(s, AggregateSeparator) || strings.HasSuffix(s, "_"):
		return fmt.Sprintf("a server in a bundle cannot have %q in its name or end in '_', since %q separates it from tool names there", AggregateSeparator, AggregateSeparator)
	case len(s)+len(AggregateSeparator)+1 > AggregateMaxName:
		return fmt.Sprintf("a server in a bundle has a name of at most %d characters, so that its prefixed tool names fit in %d", AggregateMaxName-len(AggregateSeparator)-1, AggregateMaxName)
	}
	return ""
}

func (c *Config) validateRemoteUsers(add func(path, format string, args ...any)) {
	r := c.Remote
	if len(r.Users) == 0 {
		add("remote.users", "must name at least one user")
	}
	names := make([]string, 0, len(r.Users))
	for name := range r.Users {
		names = append(names, name)
	}
	sort.Strings(names)
	emails := map[string]string{}
	for _, name := range names {
		path := "remote.users." + name
		if !TokenNameRE.MatchString(name) {
			add(path, "user names are lower-case letters, digits, '.', '_' and '-', start with a letter or digit and are at most 63 characters")
		}
		if _, admin := c.Admin.Tokens[name]; admin || c.knownToken(name) {
			add(path, "has the name of a token; user and token names share policies and audit lines, so they must differ")
		}
		u := r.Users[name]
		if u == nil {
			add(path, "is empty")
			continue
		}
		// Addresses and subjects are values, so the messages do not quote them.
		if err := CheckRemoteEmail(u.Email); err != nil {
			add(path+".email", "%s", err.Error())
		} else if other, ok := emails[strings.ToLower(u.Email)]; ok {
			add(path+".email", "is also the address of the user %s", other)
		} else {
			emails[strings.ToLower(u.Email)] = name
		}
		if strings.ContainsFunc(u.Subject, func(r rune) bool { return r <= ' ' }) {
			add(path+".subject", "must not contain spaces or control characters")
		}
		if len(u.Access) == 0 {
			add(path+".access", "must name at least one bundle or server")
		}
		seen := map[string]bool{}
		for i, a := range u.Access {
			p := fmt.Sprintf("%s.access[%d]", path, i)
			switch {
			case r.Bundles[a] == nil && c.Servers[a] == nil:
				add(p, "is not a bundle in remote.bundles or a server in servers")
			case seen[a]:
				add(p, "is listed twice")
			}
			seen[a] = true
		}
		reaches := false
		for _, b := range c.RemoteBundles() {
			reaches = reaches || len(c.RemoteReach(name, b)) > 0
		}
		if !reaches && len(u.Access) > 0 {
			c.warn(path+".access", "reaches no enabled server of any bundle, so the user cannot sign in")
		}
	}
}

// CheckRemoteEmail checks the address of a remote user: a plain email address in ASCII. The error
// does not quote it.
func CheckRemoteEmail(addr string) error {
	if a, err := mail.ParseAddress(addr); err != nil || a.Address != addr || a.Name != "" {
		return errors.New("must be a plain email address, such as person@example.com")
	}
	if _, ok := NormalEmail(addr); !ok {
		return errors.New("must be ASCII; addresses are compared without letter case only in ASCII")
	}
	return nil
}

// remoteUser reports whether name is a user of remote.users.
func (c *Config) remoteUser(name string) bool {
	return c.Remote != nil && c.Remote.Users[name] != nil
}

// checkRemoteURL accepts an https URL with a host and nothing after it, or the same with a
// loopback http host for tests.
func checkRemoteURL(raw string) error {
	if err := CheckURL(raw); err != nil {
		return err
	}
	u, _ := url.Parse(raw)
	switch {
	case !SecureURL(raw):
		return errors.New("must be https, or http on a loopback address")
	case strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" || strings.Contains(raw, "?"):
		return errors.New("must not have a path or query: it is the base of the bundle URLs")
	}
	return nil
}
