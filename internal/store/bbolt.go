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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/bcrypt"
)

var (
	bucketUsers            = []byte("users")
	bucketUsersByGitHubID  = []byte("users_by_github_id")
	bucketTokens           = []byte("tokens")
	bucketTokensByID       = []byte("tokens_by_id")
	bucketAdmins           = []byte("admins")
	bucketAdminTokens      = []byte("admin_tokens")
	bucketDomains          = []byte("domains")
	bucketDomainChallenges = []byte("domain_challenges")
	bucketLoginSessions    = []byte("login_sessions")
)

var (
	ErrNotFound            = errors.New("not found")
	ErrAlreadyExists       = errors.New("already exists")
	ErrForbidden           = errors.New("forbidden")
	ErrDomainOwnedByOthers = errors.New("domain is already verified by another user")
	ErrSessionExpired      = errors.New("login session expired")
	ErrTokenExpired        = errors.New("token expired")
	ErrUserDisabled        = errors.New("user account is disabled")
	ErrInvalidCredentials  = errors.New("invalid credentials")
)

var adminUsernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)

// User represents a regular FreeTunnel end user linked to a GitHub account.
// Regular users can only manage their own tunnels, domains, and API tokens.
type User struct {
	ID          string    `json:"id"`
	GitHubID    int64     `json:"github_id"`
	GitHubLogin string    `json:"github_login"`
	Disabled    bool      `json:"disabled,omitempty"`
	Name        string    `json:"name,omitempty"`
	Email       string    `json:"email,omitempty"`
	AvatarURL   string    `json:"avatar_url,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// APIToken stores metadata for a user's bearer token (keyed in bbolt by SHA-256 hash).
type APIToken struct {
	ID         string     `json:"id"`
	TokenHash  string     `json:"-"`
	TokenHint  string     `json:"token_hint,omitempty"`
	UserID     string     `json:"user_id"`
	Label      string     `json:"label"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt time.Time  `json:"last_used_at,omitempty"`
}

// IsExpired reports whether this token has passed its expiration timestamp.
func (t *APIToken) IsExpired(now time.Time) bool {
	return t != nil && t.ExpiresAt != nil && now.After(*t.ExpiresAt)
}

// Admin represents an independent administrator account (public-safe view, no password hash).
// Admin accounts are completely decoupled from GitHub users.
type Admin struct {
	Username  string    `json:"username"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type storedAdmin struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (a storedAdmin) toPublic() Admin {
	return Admin{
		Username:  a.Username,
		CreatedAt: a.CreatedAt,
		UpdatedAt: a.UpdatedAt,
	}
}

// AdminToken stores metadata for a time-limited administrator bearer session token.
type AdminToken struct {
	ID            string    `json:"id"`
	TokenHash     string    `json:"-"`
	AdminUsername string    `json:"admin_username"`
	Label         string    `json:"label,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	LastUsedAt    time.Time `json:"last_used_at,omitempty"`
}

// DomainRecord represents a verified domain owned by a specific GitHub user.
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
	ID          string     `json:"id"`
	State       string     `json:"state"`
	Status      string     `json:"status"` // "pending", "completed"
	UserID      string     `json:"user_id,omitempty"`
	GitHubLogin string     `json:"github_login,omitempty"`
	RawToken    string     `json:"raw_token,omitempty"`
	TokenID     string     `json:"token_id,omitempty"`
	TokenExpiry *time.Time `json:"token_expiry,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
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
			bucketTokensByID,
			bucketAdmins,
			bucketAdminTokens,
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

// =============================================================================
// Independent Admin Account Management (username + bcrypt password)
// =============================================================================

func normalizeAdminUsername(username string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(username))
	if !adminUsernameRe.MatchString(u) {
		return "", fmt.Errorf("invalid admin username %q (must be 2-63 lowercase letters, digits, '.', '_', or '-')", username)
	}
	return u, nil
}

func hashPassword(plain string) (string, error) {
	if len(plain) < 8 {
		return "", fmt.Errorf("admin password must be at least 8 characters")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

// UpsertAdmin creates or updates an administrator account (used for bootstrap on startup).
func (s *Store) UpsertAdmin(username, plainPassword string) (*Admin, error) {
	u, err := normalizeAdminUsername(username)
	if err != nil {
		return nil, err
	}
	pwHash, err := hashPassword(plainPassword)
	if err != nil {
		return nil, err
	}

	var rec storedAdmin
	now := time.Now().UTC()
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAdmins)
		if raw := b.Get([]byte(u)); raw != nil {
			_ = json.Unmarshal(raw, &rec)
		}
		if rec.CreatedAt.IsZero() {
			rec.CreatedAt = now
		}
		rec.Username = u
		rec.PasswordHash = pwHash
		rec.UpdatedAt = now
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put([]byte(u), encoded)
	})
	if err != nil {
		return nil, err
	}
	pub := rec.toPublic()
	return &pub, nil
}

// CreateAdmin creates a new administrator account and fails with ErrAlreadyExists if the username is taken.
func (s *Store) CreateAdmin(username, plainPassword string) (*Admin, error) {
	u, err := normalizeAdminUsername(username)
	if err != nil {
		return nil, err
	}
	pwHash, err := hashPassword(plainPassword)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	rec := storedAdmin{
		Username:     u,
		PasswordHash: pwHash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAdmins)
		if b.Get([]byte(u)) != nil {
			return ErrAlreadyExists
		}
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return b.Put([]byte(u), encoded)
	})
	if err != nil {
		return nil, err
	}
	pub := rec.toPublic()
	return &pub, nil
}

// UpdateAdminPassword changes an existing administrator's password and revokes their active sessions.
func (s *Store) UpdateAdminPassword(username, plainPassword string) error {
	u, err := normalizeAdminUsername(username)
	if err != nil {
		return err
	}
	pwHash, err := hashPassword(plainPassword)
	if err != nil {
		return err
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAdmins)
		raw := b.Get([]byte(u))
		if raw == nil {
			return ErrNotFound
		}
		var rec storedAdmin
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		rec.PasswordHash = pwHash
		rec.UpdatedAt = time.Now().UTC()
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(u), encoded); err != nil {
			return err
		}
		return revokeAdminTokensTx(tx.Bucket(bucketAdminTokens), u)
	})
}

// DeleteAdmin removes an administrator account and revokes all their session tokens.
func (s *Store) DeleteAdmin(username string) error {
	u, err := normalizeAdminUsername(username)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAdmins)
		if b.Get([]byte(u)) == nil {
			return ErrNotFound
		}
		if err := b.Delete([]byte(u)); err != nil {
			return err
		}
		return revokeAdminTokensTx(tx.Bucket(bucketAdminTokens), u)
	})
}

// ListAdmins returns all registered administrator accounts (without password hashes).
func (s *Store) ListAdmins() ([]Admin, error) {
	var admins []Admin
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketAdmins).ForEach(func(_, v []byte) error {
			var a storedAdmin
			if err := json.Unmarshal(v, &a); err != nil {
				return err
			}
			admins = append(admins, a.toPublic())
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(admins, func(i, j int) bool {
		return admins[i].Username < admins[j].Username
	})
	return admins, nil
}

// AuthenticateAdminPassword verifies an administrator's username and password using bcrypt.
func (s *Store) AuthenticateAdminPassword(username, plainPassword string) (*Admin, error) {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" || plainPassword == "" {
		return nil, ErrInvalidCredentials
	}

	var rec storedAdmin
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketAdmins).Get([]byte(u))
		if raw == nil {
			return ErrInvalidCredentials
		}
		return json.Unmarshal(raw, &rec)
	})
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(rec.PasswordHash), []byte(plainPassword)); err != nil {
		return nil, ErrInvalidCredentials
	}
	pub := rec.toPublic()
	return &pub, nil
}

// CreateAdminToken issues a time-limited administrator bearer token (fta_<hex>).
func (s *Store) CreateAdminToken(username, label string, ttl time.Duration) (string, *AdminToken, error) {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	u := strings.ToLower(strings.TrimSpace(username))
	secret, err := randomHex(32)
	if err != nil {
		return "", nil, err
	}
	idHex, err := randomHex(8)
	if err != nil {
		return "", nil, err
	}
	rawToken := "fta_" + secret
	tokenHash := HashToken(rawToken)
	now := time.Now().UTC()

	rec := AdminToken{
		ID:            "atok_" + idHex,
		TokenHash:     tokenHash,
		AdminUsername: u,
		Label:         label,
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
		LastUsedAt:    now,
	}

	err = s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketAdmins).Get([]byte(u)) == nil {
			return ErrNotFound
		}
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketAdminTokens).Put([]byte(tokenHash), encoded)
	})
	if err != nil {
		return "", nil, err
	}
	return rawToken, &rec, nil
}

// AuthenticateAdminToken validates an administrator bearer token and verifies expiration.
func (s *Store) AuthenticateAdminToken(rawToken string) (*Admin, *AdminToken, error) {
	tokenHash := HashToken(rawToken)
	now := time.Now().UTC()
	var admin Admin
	var tok AdminToken

	err := s.db.View(func(tx *bolt.Tx) error {
		tokRaw := tx.Bucket(bucketAdminTokens).Get([]byte(tokenHash))
		if tokRaw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(tokRaw, &tok); err != nil {
			return err
		}
		if now.After(tok.ExpiresAt) {
			return ErrTokenExpired
		}
		adminRaw := tx.Bucket(bucketAdmins).Get([]byte(tok.AdminUsername))
		if adminRaw == nil {
			return ErrNotFound
		}
		var stored storedAdmin
		if err := json.Unmarshal(adminRaw, &stored); err != nil {
			return err
		}
		admin = stored.toPublic()
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return &admin, &tok, nil
}

// RevokeAdminToken deletes an administrator session token.
func (s *Store) RevokeAdminToken(rawToken string) error {
	tokenHash := HashToken(rawToken)
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketAdminTokens).Delete([]byte(tokenHash))
	})
}

// =============================================================================
// Regular GitHub User Management & Multi-Token Lifecycle
// =============================================================================

// UpsertGitHubUser creates or updates a regular user linked to a GitHub account.
func (s *Store) UpsertGitHubUser(githubID int64, login, name, email, avatarURL string) (*User, error) {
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

// GetUser retrieves a regular GitHub user by internal ID.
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
	return &u, nil
}

// ListUsers returns all registered GitHub users sorted by creation time (admin operation).
func (s *Store) ListUsers() ([]User, error) {
	var users []User
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketUsers).ForEach(func(_, v []byte) error {
			var u User
			if err := json.Unmarshal(v, &u); err != nil {
				return err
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

// SetUserDisabled enables or disables a GitHub user account. Disabling revokes all their API tokens.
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
			if err := revokeUserTokensTx(tx.Bucket(bucketTokens), tx.Bucket(bucketTokensByID), userID); err != nil {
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

// CreateAPIToken generates a new random bearer token for userID with optional TTL (ttl <= 0 means no expiration),
// stores its SHA-256 hash and metadata in bbolt, and returns the raw token (shown once) and metadata.
func (s *Store) CreateAPIToken(userID, label string, ttl time.Duration) (string, *APIToken, error) {
	secret, err := randomHex(32)
	if err != nil {
		return "", nil, err
	}
	idHex, err := randomHex(8)
	if err != nil {
		return "", nil, err
	}
	rawToken := "ft_" + secret
	tokenHash := HashToken(rawToken)
	now := time.Now().UTC()

	var expiresAt *time.Time
	if ttl > 0 {
		exp := now.Add(ttl)
		expiresAt = &exp
	}

	label = strings.TrimSpace(label)
	if label == "" {
		label = "default"
	}

	rec := APIToken{
		ID:         "tok_" + idHex,
		TokenHash:  tokenHash,
		TokenHint:  rawToken[:7] + "..." + rawToken[len(rawToken)-4:],
		UserID:     userID,
		Label:      label,
		CreatedAt:  now,
		ExpiresAt:  expiresAt,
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
		if err := tx.Bucket(bucketTokens).Put([]byte(tokenHash), encoded); err != nil {
			return err
		}
		return tx.Bucket(bucketTokensByID).Put([]byte(rec.ID), []byte(tokenHash))
	})
	if err != nil {
		return "", nil, err
	}
	return rawToken, &rec, nil
}

// AuthenticateToken validates a user bearer token, enforces expiration & active user status,
// and opportunistically updates LastUsedAt.
func (s *Store) AuthenticateToken(rawToken string) (*User, *APIToken, error) {
	tokenHash := HashToken(rawToken)
	now := time.Now().UTC()
	var user User
	var tok APIToken
	var needsLastUsedUpdate bool

	err := s.db.View(func(tx *bolt.Tx) error {
		tokRaw := tx.Bucket(bucketTokens).Get([]byte(tokenHash))
		if tokRaw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(tokRaw, &tok); err != nil {
			return err
		}
		if tok.IsExpired(now) {
			return ErrTokenExpired
		}
		userRaw := tx.Bucket(bucketUsers).Get([]byte(tok.UserID))
		if userRaw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(userRaw, &user); err != nil {
			return err
		}
		if user.Disabled {
			return ErrUserDisabled
		}
		if now.Sub(tok.LastUsedAt) > time.Minute {
			needsLastUsedUpdate = true
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	if needsLastUsedUpdate {
		_ = s.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(bucketTokens)
			raw := b.Get([]byte(tokenHash))
			if raw == nil {
				return nil
			}
			var cur APIToken
			if err := json.Unmarshal(raw, &cur); err != nil {
				return nil
			}
			cur.LastUsedAt = now
			if encoded, err := json.Marshal(cur); err == nil {
				_ = b.Put([]byte(tokenHash), encoded)
				tok.LastUsedAt = now
			}
			return nil
		})
	}

	return &user, &tok, nil
}

// ListUserTokens returns all API tokens owned by userID, newest first.
func (s *Store) ListUserTokens(userID string) ([]APIToken, error) {
	var tokens []APIToken
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketTokens).ForEach(func(_, v []byte) error {
			var tok APIToken
			if err := json.Unmarshal(v, &tok); err != nil {
				return err
			}
			if tok.UserID == userID {
				tokens = append(tokens, tok)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(tokens, func(i, j int) bool {
		if tokens[i].CreatedAt.Equal(tokens[j].CreatedAt) {
			return tokens[i].ID < tokens[j].ID
		}
		return tokens[i].CreatedAt.After(tokens[j].CreatedAt)
	})
	return tokens, nil
}

// RevokeUserTokenByID revokes a specific token ID if and only if it belongs to userID.
func (s *Store) RevokeUserTokenByID(userID, tokenID string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		byID := tx.Bucket(bucketTokensByID)
		byHash := tx.Bucket(bucketTokens)

		hashBytes := byID.Get([]byte(tokenID))
		if hashBytes == nil {
			return ErrNotFound
		}
		raw := byHash.Get(hashBytes)
		if raw == nil {
			_ = byID.Delete([]byte(tokenID))
			return ErrNotFound
		}
		var tok APIToken
		if err := json.Unmarshal(raw, &tok); err != nil {
			return err
		}
		if tok.UserID != userID {
			return ErrForbidden
		}
		if err := byHash.Delete(hashBytes); err != nil {
			return err
		}
		return byID.Delete([]byte(tokenID))
	})
}

// RevokeToken deletes a bearer token from bbolt by its raw secret.
func (s *Store) RevokeToken(rawToken string) error {
	tokenHash := HashToken(rawToken)
	return s.db.Update(func(tx *bolt.Tx) error {
		byHash := tx.Bucket(bucketTokens)
		byID := tx.Bucket(bucketTokensByID)
		if raw := byHash.Get([]byte(tokenHash)); raw != nil {
			var tok APIToken
			if json.Unmarshal(raw, &tok) == nil && tok.ID != "" {
				_ = byID.Delete([]byte(tok.ID))
			}
		}
		return byHash.Delete([]byte(tokenHash))
	})
}

// =============================================================================
// OAuth Login Sessions
// =============================================================================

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
func (s *Store) CompleteLoginSession(sessionID, userID, githubLogin, rawToken string, tokMeta *APIToken) error {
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
		if tokMeta != nil {
			sess.TokenID = tokMeta.ID
			sess.TokenExpiry = tokMeta.ExpiresAt
		}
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

// =============================================================================
// Domains & CNAME Challenges
// =============================================================================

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

func revokeUserTokensTx(byHash, byID *bolt.Bucket, userID string) error {
	var hashes [][]byte
	var ids [][]byte
	_ = byHash.ForEach(func(k, v []byte) error {
		var tok APIToken
		if err := json.Unmarshal(v, &tok); err == nil && tok.UserID == userID {
			hashes = append(hashes, append([]byte(nil), k...))
			if tok.ID != "" {
				ids = append(ids, []byte(tok.ID))
			}
		}
		return nil
	})
	for _, k := range hashes {
		if err := byHash.Delete(k); err != nil {
			return err
		}
	}
	for _, id := range ids {
		_ = byID.Delete(id)
	}
	return nil
}

func revokeAdminTokensTx(b *bolt.Bucket, username string) error {
	var toDelete [][]byte
	_ = b.ForEach(func(k, v []byte) error {
		var tok AdminToken
		if err := json.Unmarshal(v, &tok); err == nil && tok.AdminUsername == username {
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
