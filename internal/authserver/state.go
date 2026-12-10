package authserver

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// stateVersion is the version of the state file format.
const stateVersion = 1

// maxStateBytes bounds the state file.
const maxStateBytes = 16 << 20

// state is what survives a restart: registered clients, refresh grants and the subjects
// recorded at first sign-in. Tokens appear only as SHA-256 digests.
type state struct {
	Version  int                       `json:"version"`
	Clients  map[string]*client        `json:"clients"`
	Grants   map[string]*grant         `json:"grants"`
	Subjects map[string]*subjectRecord `json:"subjects"` // user → the account of its first sign-in
}

// subjectRecord is the account a user signed in with first, valid while the user's address and
// provider stay the same.
type subjectRecord struct {
	Issuer  string `json:"issuer"`
	Email   string `json:"email"`
	Subject string `json:"subject"`
}

// matches reports whether the record is for id's provider and address.
func (r *subjectRecord) matches(id identity) bool {
	return r != nil && r.Issuer == id.Issuer && r.Email == id.Email
}

// client is a dynamically registered client.
type client struct {
	Name         string   `json:"name,omitempty"`
	RedirectURIs []string `json:"redirectURIs"`
	// AuthMethod is its token endpoint auth method: none, client_secret_post or
	// client_secret_basic.
	AuthMethod string    `json:"authMethod"`
	SecretHash string    `json:"secretHash,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	UsedAt     time.Time `json:"usedAt,omitzero"`
}

// grant is one sign-in of a user through a client for a bundle, and its refresh token.
type grant struct {
	User   string `json:"user"`
	Client string `json:"client"`
	Bundle string `json:"bundle"`
	// Resource is the bundle URL, and Issuer, Email and Subject the account, at sign-in; a
	// change of any ends the grant.
	Resource string `json:"resource"`
	Issuer   string `json:"issuer"`
	Email    string `json:"email"`
	Subject  string `json:"subject"`
	// RefreshHash is the digest of the current refresh token; Retired holds those it replaced,
	// whose use again revokes the grant.
	RefreshHash string    `json:"refreshHash"`
	Retired     []string  `json:"retired,omitempty"`
	ExpiresAt   time.Time `json:"expiresAt"` // the sign-in's end; refreshes do not move it
	CreatedAt   time.Time `json:"createdAt"`
	RefreshedAt time.Time `json:"refreshedAt,omitzero"`
}

// maxRetired bounds the retired refresh digests a grant keeps.
const maxRetired = 256

func newState() *state {
	return &state{Version: stateVersion, Clients: map[string]*client{}, Grants: map[string]*grant{}, Subjects: map[string]*subjectRecord{}}
}

// loadState reads the state file; a missing file is an empty state.
func loadState(path string) (*state, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is under the gate's own state directory
	if errors.Is(err, fs.ErrNotExist) {
		return newState(), nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxStateBytes {
		return nil, fmt.Errorf("the remote state file is larger than %d bytes", maxStateBytes)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("the remote state file is readable by others (mode %04o); make it 0600", fi.Mode().Perm())
	}
	st := newState()
	if err := json.NewDecoder(f).Decode(st); err != nil {
		return nil, errors.New("the remote state file is not valid JSON")
	}
	if st.Version != stateVersion {
		return nil, fmt.Errorf("unknown remote state file version %d", st.Version)
	}
	if st.Clients == nil {
		st.Clients = map[string]*client{}
	}
	if st.Grants == nil {
		st.Grants = map[string]*grant{}
	}
	if st.Subjects == nil {
		st.Subjects = map[string]*subjectRecord{}
	}
	return st, nil
}

// save writes the state file atomically with mode 0600.
func (st *state) save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// The rename is durable once the directory is synced.
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// randomToken returns 32 random bytes, base64url without padding.
func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// digest is the hex SHA-256 of a token.
func digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
