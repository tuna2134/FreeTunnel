package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

var (
	bucketUsers            = []byte("users")
	bucketUsersByGitHubID  = []byte("users_by_github_id")
	bucketTokens           = []byte("tokens")
	bucketDomains          = []byte("domains")
	bucketDomainChallenges = []byte("domain_challenges")
	bucketLoginSessions    = []byte("login_sessions")
)

var (
	ErrNotFound            = errors.New("not found")
	ErrDomainOwnedByOthers = errors.New("domain is already verified by another user")
	ErrSessionExpired      = errors.New("login session expired")
	ErrUserDisabled        = errors.New("user account is disabled")
	ErrInvalidRole         = errors.New("invalid role (must be \"admin\" or \"user\")")
)

// User represents a FreeTunnel user linked to a GitHub account.
type User struct {
	ID          string    `json:"id"`
	GitHubID    int64     `json:"github_id"`
	GitHubLogin string    `json:"github_login"`
	Role        string    `json:"role"`
	Disabled    bool      `json:"disabled,omitempty"`
	Name        string    `json:"name,omitempty"`
	Email       string    `json:"email,omitempty"`
	AvatarURL   string    `json:"avatar_url,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// IsAdmin reports whether the user holds the administrator role.
func (u *User) IsAdmin() bool {
	return u != nil && u.Role == RoleAdmin
}

// APIToken stores metadata for an issued bearer token (keyed by SHA-256 hash).
type APIToken struct {
	TokenHash  string    `json:"token_hash"`
	UserID     string    `json:"user_id"`
	Label      string    `json:"label,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
}

// DomainRecord represents a verified domain owned by a specific user.
type DomainRecord struct {
	Domain      string    `json:"domain"`
	UserID      string    `json:"user_id"`
	CNAMEHost   string    `json:"cname_host"`
	CNAMETarget string    `json:"cname_target"`
	Verified    bool      `json:"verified"`
	VerifiedAt  time.Time `json:"verified_at"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// DomainChallenge stores a pending CNAME verification challenge for a (user, domain) pair.
type DomainChallenge struct {
	Domain      string    `json:"domain"`
	UserID      string    `json:"user_id"`
	Token       string    `json:"token"`
	CNAMEHost   string    `json:"cname_host"`
	CNAMETarget string    `json:"cname_target"`
	CreatedAt   time.Time `json:"created_at"`
}

// LoginSession tracks an in-flight CLI GitHub OAuth login request.
type LoginSession struct {
	ID          string    `json:"id"`
	State       string    `json:"state"`
	Status      string    `json:"status"` // "pending", "completed"
	UserID      string    `json:"user_id,omitempty"`
	GitHubLogin string    `json:"github_login,omitempty"`
	RawToken    string    `json:"raw_token,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// Store provides bbolt-backed persistence for FreeTunnel.
type Store struct {
	db *bolt.DB
}

// Open initializes or opens a bbolt database at path and ensures all required buckets exist.
func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}

	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open bbolt db %q: %w", path, err)
	}

	err = db.Update(func(tx *bolt.Tx) error {
		buckets := [][]byte{
			bucketUsers,
			bucketUsersByGitHubID,
			bucketTokens,
			bucketDomains,
			bucketDomainChallenges,
			bucketLoginSessions,
		}
		for _, b := range buckets {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return fmt.Errorf("create bucket %q: %w", string(b), err)
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{db: db}, nil
}

// Close closes the underlying bbolt database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// UpsertGitHubUser creates or updates a user linked to a GitHub account.
// If promoteAdmin is true, the user is granted the admin role; otherwise existing roles are preserved
// and new users default to RoleUser.
func (s *Store) UpsertGitHubUser(githubID int64, login, name, email, avatarURL string, promoteAdmin bool) (*User, error) {
	if githubID <= 0 {
		return nil, fmt.Errorf("invalid github_id: %d", githubID)
	}
	if strings.TrimSpace(login) == "" {
		return nil, fmt.Errorf("github_login is required")
	}

	var result User
	now := time.Now().UTC()
	ghKey := []byte(strconv.FormatInt(githubID, 10))

	err := s.db.Update(func(tx *bolt.Tx) error {
		usersB := tx.Bucket(bucketUsers)
		ghIdxB := tx.Bucket(bucketUsersByGitHubID)

		if existingID := ghIdxB.Get(ghKey); existingID != nil {
			if raw := usersB.Get(existingID); raw != nil {
				if err := json.Unmarshal(raw, &result); err != nil {
					return err
				}
			}
		}

		if result.ID == "" {
			id, err := randomHex(12)
			if err != nil {
				return err
			}
			result.ID = "usr_" + id
			result.CreatedAt = now
		}

		if promoteAdmin {
			result.Role = RoleAdmin
		} else if result.Role == "" {
			result.Role = RoleUser
		}

		result.GitHubID = githubID
		result.GitHubLogin = login
		result.Name = name
		result.Email = email
		result.AvatarURL = avatarURL
		result.UpdatedAt = now

		encoded, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := usersB.Put([]byte(result.ID), encoded); err != nil {
			return err
		}
		if err := ghIdxB.Put(ghKey, []byte(result.ID)); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// GetUser retrieves a user by internal ID.
func (s *Store) GetUser(userID string) (*User, error) {
	var u User
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketUsers).Get([]byte(userID))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &u)
	})
	if err != nil {
		return nil, err
	}
	if u.Role == "" {
		u.Role = RoleUser
	}
	return &u, nil
}

// ListUsers returns all registered users sorted by creation time (admin operation).
func (s *Store) ListUsers() ([]User, error) {
	var users []User
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketUsers).ForEach(func(_, v []byte) error {
			var u User
			if err := json.Unmarshal(v, &u); err != nil {
				return err
			}
			if u.Role == "" {
				u.Role = RoleUser
			}
			users = append(users, u)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].CreatedAt.Equal(users[j].CreatedAt) {
			return users[i].ID < users[j].ID
		}
		return users[i].CreatedAt.Before(users[j].CreatedAt)
	})
	return users, nil
}

// SetUserRole updates a user's role ("admin" or "user") (admin operation).
func (s *Store) SetUserRole(userID, role string) (*User, error) {
	role = strings.TrimSpace(strings.ToLower(role))
	if role != RoleAdmin && role != RoleUser {
		return nil, ErrInvalidRole
	}

	var u User
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketUsers)
		raw := b.Get([]byte(userID))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &u); err != nil {
			return err
		}
		u.Role = role
		u.UpdatedAt = time.Now().UTC()
		encoded, err := json.Marshal(u)
		if err != nil {
			return err
		}
		return b.Put([]byte(userID), encoded)
	})
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// SetUserDisabled enables or disables a user account. Disabling a user revokes all their API tokens.
func (s *Store) SetUserDisabled(userID string, disabled bool) (*User, error) {
	var u User
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketUsers)
		raw := b.Get([]byte(userID))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &u); err != nil {
			return err
		}
		if u.Role == "" {
			u.Role = RoleUser
		}
		u.Disabled = disabled
		u.UpdatedAt = time.Now().UTC()
		encoded, err := json.Marshal(u)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(userID), encoded); err != nil {
			return err
		}
		if disabled {
			if err := revokeUserTokensTx(tx.Bucket(bucketTokens), userID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// CreateAPIToken generates a new random bearer token, stores its SHA-256 hash in bbolt, and returns the raw token.
func (s *Store) CreateAPIToken(userID, label string) (string, error) {
	secret, err := randomHex(32)
	if err != nil {
		return "", err
	}
	rawToken := "ft_" + secret
	tokenHash := HashToken(rawToken)
	now := time.Now().UTC()

	rec := APIToken{
		TokenHash:  tokenHash,
		UserID:     userID,
		Label:      label,
		CreatedAt:  now,
		LastUsedAt: now,
	}

	err = s.db.Update(func(tx *bolt.Tx) error {
		userRaw := tx.Bucket(bucketUsers).Get([]byte(userID))
		if userRaw == nil {
			return ErrNotFound
		}
		var u User
		if err := json.Unmarshal(userRaw, &u); err != nil {
			return err
		}
		if u.Disabled {
			return ErrUserDisabled
		}
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketTokens).Put([]byte(tokenHash), encoded)
	})
	if err != nil {
		return "", err
	}
	return rawToken, nil
}

// AuthenticateToken validates a bearer token and returns the associated active user.
func (s *Store) AuthenticateToken(rawToken string) (*User, error) {
	tokenHash := HashToken(rawToken)
	var user User

	err := s.db.View(func(tx *bolt.Tx) error {
		tokRaw := tx.Bucket(bucketTokens).Get([]byte(tokenHash))
		if tokRaw == nil {
			return ErrNotFound
		}
		var tok APIToken
		if err := json.Unmarshal(tokRaw, &tok); err != nil {
			return err
		}
		userRaw := tx.Bucket(bucketUsers).Get([]byte(tok.UserID))
		if userRaw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(userRaw, &user); err != nil {
			return err
		}
		if user.Role == "" {
			user.Role = RoleUser
		}
		if user.Disabled {
			return ErrUserDisabled
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// RevokeToken deletes a bearer token from bbolt.
func (s *Store) RevokeToken(rawToken string) error {
	tokenHash := HashToken(rawToken)
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketTokens).Delete([]byte(tokenHash))
	})
}

// CreateLoginSession creates a short-lived OAuth login session for CLI polling.
func (s *Store) CreateLoginSession(ttl time.Duration) (*LoginSession, error) {
	id, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	state, err := randomHex(24)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	sess := LoginSession{
		ID:        id,
		State:     state,
		Status:    "pending",
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLoginSessions)
		_ = pruneExpiredSessionsTx(b, now)
		encoded, err := json.Marshal(sess)
		if err != nil {
			return err
		}
		return b.Put([]byte(sess.ID), encoded)
	})
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

// GetLoginSession fetches a login session by ID.
func (s *Store) GetLoginSession(id string) (*LoginSession, error) {
	var sess LoginSession
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketLoginSessions).Get([]byte(id))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &sess)
	})
	if err != nil {
		return nil, err
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		return nil, ErrSessionExpired
	}
	return &sess, nil
}

// FindLoginSessionByState looks up a pending login session by OAuth state parameter.
func (s *Store) FindLoginSessionByState(state string) (*LoginSession, error) {
	var found *LoginSession
	now := time.Now().UTC()
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLoginSessions)
		return b.ForEach(func(_, v []byte) error {
			var sess LoginSession
			if err := json.Unmarshal(v, &sess); err != nil {
				return nil
			}
			if sess.State == state {
				if now.After(sess.ExpiresAt) {
					return ErrSessionExpired
				}
				copied := sess
				found = &copied
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, ErrNotFound
	}
	return found, nil
}

// CompleteLoginSession marks a login session completed and attaches the newly issued API token.
func (s *Store) CompleteLoginSession(sessionID, userID, githubLogin, rawToken string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLoginSessions)
		raw := b.Get([]byte(sessionID))
		if raw == nil {
			return ErrNotFound
		}
		var sess LoginSession
		if err := json.Unmarshal(raw, &sess); err != nil {
			return err
		}
		if time.Now().UTC().After(sess.ExpiresAt) {
			_ = b.Delete([]byte(sessionID))
			return ErrSessionExpired
		}
		sess.Status = "completed"
		sess.UserID = userID
		sess.GitHubLogin = githubLogin
		sess.RawToken = rawToken
		encoded, err := json.Marshal(sess)
		if err != nil {
			return err
		}
		return b.Put([]byte(sessionID), encoded)
	})
}

// ConsumeLoginSession deletes a completed login session once the CLI has retrieved the token.
func (s *Store) ConsumeLoginSession(sessionID string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketLoginSessions).Delete([]byte(sessionID))
	})
}

// GetDomain returns the verified domain record if one exists.
func (s *Store) GetDomain(domain string) (*DomainRecord, error) {
	var rec DomainRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketDomains).Get([]byte(domain))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &rec)
	})
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// IsDomainVerified reports whether a domain is verified and registered in bbolt.
func (s *Store) IsDomainVerified(domain string) (bool, error) {
	rec, err := s.GetDomain(domain)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return rec.Verified, nil
}

// ListUserDomains returns all verified domains owned by userID, sorted alphabetically.
func (s *Store) ListUserDomains(userID string) ([]DomainRecord, error) {
	var domains []DomainRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketDomains).ForEach(func(_, v []byte) error {
			var rec DomainRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if rec.UserID == userID {
				domains = append(domains, rec)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(domains, func(i, j int) bool {
		return domains[i].Domain < domains[j].Domain
	})
	return domains, nil
}

// ListAllDomains returns all verified domains across all users (admin operation).
func (s *Store) ListAllDomains() ([]DomainRecord, error) {
	var domains []DomainRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketDomains).ForEach(func(_, v []byte) error {
			var rec DomainRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			domains = append(domains, rec)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(domains, func(i, j int) bool {
		return domains[i].Domain < domains[j].Domain
	})
	return domains, nil
}

// GetOrCreateDomainChallenge returns an existing CNAME challenge for (userID, domain) or creates a new one.
// If the domain is already verified by another user, ErrDomainOwnedByOthers is returned.
func (s *Store) GetOrCreateDomainChallenge(userID, domain, verifyBaseDomain string) (*DomainChallenge, error) {
	var ch DomainChallenge
	key := challengeKey(userID, domain)
	base := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(verifyBaseDomain)), ".")

	err := s.db.Update(func(tx *bolt.Tx) error {
		if raw := tx.Bucket(bucketDomains).Get([]byte(domain)); raw != nil {
			var existing DomainRecord
			if err := json.Unmarshal(raw, &existing); err != nil {
				return err
			}
			if existing.Verified && existing.UserID != userID {
				return ErrDomainOwnedByOthers
			}
		}

		cb := tx.Bucket(bucketDomainChallenges)
		if raw := cb.Get(key); raw != nil {
			if err := json.Unmarshal(raw, &ch); err == nil && ch.Token != "" {
				expectedTarget := fmt.Sprintf("%s.verify.%s", ch.Token, base)
				if ch.CNAMETarget != expectedTarget {
					ch.CNAMETarget = expectedTarget
					if encoded, err := json.Marshal(ch); err == nil {
						_ = cb.Put(key, encoded)
					}
				}
				return nil
			}
		}

		tokHex, err := randomHex(10)
		if err != nil {
			return err
		}
		token := "ft-" + tokHex
		ch = DomainChallenge{
			Domain:      domain,
			UserID:      userID,
			Token:       token,
			CNAMEHost:   "_freetunnel." + domain,
			CNAMETarget: fmt.Sprintf("%s.verify.%s", token, base),
			CreatedAt:   time.Now().UTC(),
		}
		encoded, err := json.Marshal(ch)
		if err != nil {
			return err
		}
		return cb.Put(key, encoded)
	})
	if err != nil {
		return nil, err
	}
	return &ch, nil
}

// MarkDomainVerified atomically persists verified ownership for a domain and removes the pending challenge.
func (s *Store) MarkDomainVerified(userID, domain, cnameHost, cnameTarget string) (*DomainRecord, error) {
	var rec DomainRecord
	now := time.Now().UTC()

	err := s.db.Update(func(tx *bolt.Tx) error {
		db := tx.Bucket(bucketDomains)
		if raw := db.Get([]byte(domain)); raw != nil {
			var existing DomainRecord
			if err := json.Unmarshal(raw, &existing); err != nil {
				return err
			}
			if existing.Verified && existing.UserID != userID {
				return ErrDomainOwnedByOthers
			}
			rec = existing
		}

		if rec.CreatedAt.IsZero() {
			rec.CreatedAt = now
		}
		rec.Domain = domain
		rec.UserID = userID
		rec.CNAMEHost = cnameHost
		rec.CNAMETarget = cnameTarget
		rec.Verified = true
		rec.VerifiedAt = now
		rec.UpdatedAt = now

		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := db.Put([]byte(domain), encoded); err != nil {
			return err
		}
		_ = tx.Bucket(bucketDomainChallenges).Delete(challengeKey(userID, domain))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// DeleteDomain removes a domain owned by userID (and any pending challenge for it).
func (s *Store) DeleteDomain(userID, domain string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		db := tx.Bucket(bucketDomains)
		raw := db.Get([]byte(domain))
		if raw != nil {
			var rec DomainRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				return err
			}
			if rec.UserID != userID {
				return ErrDomainOwnedByOthers
			}
			if err := db.Delete([]byte(domain)); err != nil {
				return err
			}
		}
		_ = tx.Bucket(bucketDomainChallenges).Delete(challengeKey(userID, domain))
		if raw == nil {
			return ErrNotFound
		}
		return nil
	})
}

// AdminDeleteDomain removes a domain regardless of owner (admin operation).
func (s *Store) AdminDeleteDomain(domain string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		db := tx.Bucket(bucketDomains)
		if db.Get([]byte(domain)) == nil {
			return ErrNotFound
		}
		return db.Delete([]byte(domain))
	})
}

// HashToken returns the lowercase hex SHA-256 hash of a raw API token.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func challengeKey(userID, domain string) []byte {
	return []byte(userID + "\x00" + domain)
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func revokeUserTokensTx(b *bolt.Bucket, userID string) error {
	var toDelete [][]byte
	_ = b.ForEach(func(k, v []byte) error {
		var tok APIToken
		if err := json.Unmarshal(v, &tok); err == nil && tok.UserID == userID {
			toDelete = append(toDelete, append([]byte(nil), k...))
		}
		return nil
	})
	for _, k := range toDelete {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

func pruneExpiredSessionsTx(b *bolt.Bucket, now time.Time) error {
	var expiredKeys [][]byte
	_ = b.ForEach(func(k, v []byte) error {
		var sess LoginSession
		if err := json.Unmarshal(v, &sess); err != nil || now.After(sess.ExpiresAt) {
			cp := append([]byte(nil), k...)
			expiredKeys = append(expiredKeys, cp)
		}
		return nil
	})
	for _, k := range expiredKeys {
		_ = b.Delete(k)
	}
	return nil
}
