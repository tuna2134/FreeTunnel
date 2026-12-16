package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStorePersistenceUsersTokensAndDomains(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "freetunnel.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	u1, err := st.UpsertGitHubUser(1001, "octocat", "The Octocat", "octo@example.com", "https://example.com/a.png")
	if err != nil {
		t.Fatalf("UpsertGitHubUser: %v", err)
	}
	u1Again, err := st.UpsertGitHubUser(1001, "octocat-new", "The Octocat", "octo@example.com", "")
	if err != nil {
		t.Fatalf("UpsertGitHubUser update: %v", err)
	}
	if u1.ID != u1Again.ID {
		t.Fatalf("expected same internal user ID on GitHub ID upsert, got %s vs %s", u1.ID, u1Again.ID)
	}
	if u1Again.GitHubLogin != "octocat-new" {
		t.Fatalf("expected updated login, got %s", u1Again.GitHubLogin)
	}

	u2, err := st.UpsertGitHubUser(2002, "bob", "Bob", "", "")
	if err != nil {
		t.Fatalf("UpsertGitHubUser u2: %v", err)
	}

	tok, err := st.CreateAPIToken(u1.ID, "cli")
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	// Challenge + verify domain for u1.
	ch, err := st.GetOrCreateDomainChallenge(u1.ID, "app.example.com", "freetunnel.local")
	if err != nil {
		t.Fatalf("GetOrCreateDomainChallenge: %v", err)
	}
	if ch.CNAMEHost != "_freetunnel.app.example.com" {
		t.Fatalf("unexpected CNAMEHost: %s", ch.CNAMEHost)
	}

	// Calling GetOrCreateDomainChallenge again returns the same token.
	ch2, err := st.GetOrCreateDomainChallenge(u1.ID, "app.example.com", "freetunnel.local")
	if err != nil {
		t.Fatalf("GetOrCreateDomainChallenge second call: %v", err)
	}
	if ch.Token != ch2.Token {
		t.Fatalf("expected stable challenge token, got %s vs %s", ch.Token, ch2.Token)
	}

	rec, err := st.MarkDomainVerified(u1.ID, "app.example.com", ch.CNAMEHost, ch.CNAMETarget)
	if err != nil {
		t.Fatalf("MarkDomainVerified: %v", err)
	}
	if !rec.Verified || rec.UserID != u1.ID {
		t.Fatalf("unexpected verified record: %+v", rec)
	}

	// u2 cannot claim an already-verified domain.
	if _, err := st.GetOrCreateDomainChallenge(u2.ID, "app.example.com", "freetunnel.local"); !errors.Is(err, ErrDomainOwnedByOthers) {
		t.Fatalf("expected ErrDomainOwnedByOthers, got %v", err)
	}

	// Close and reopen bbolt to confirm durability on disk.
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Re-open bbolt: %v", err)
	}
	defer st2.Close()

	authUser, err := st2.AuthenticateToken(tok)
	if err != nil {
		t.Fatalf("AuthenticateToken after reopen: %v", err)
	}
	if authUser.ID != u1.ID || authUser.GitHubLogin != "octocat-new" {
		t.Fatalf("unexpected authenticated user after reopen: %+v", authUser)
	}

	verified, err := st2.IsDomainVerified("app.example.com")
	if err != nil || !verified {
		t.Fatalf("expected domain verified after reopen, got verified=%v err=%v", verified, err)
	}

	domains, err := st2.ListUserDomains(u1.ID)
	if err != nil || len(domains) != 1 || domains[0].Domain != "app.example.com" {
		t.Fatalf("unexpected user domains: %+v err=%v", domains, err)
	}

	// Login session lifecycle.
	sess, err := st2.CreateLoginSession(5 * time.Minute)
	if err != nil {
		t.Fatalf("CreateLoginSession: %v", err)
	}
	foundByState, err := st2.FindLoginSessionByState(sess.State)
	if err != nil || foundByState.ID != sess.ID {
		t.Fatalf("FindLoginSessionByState failed: %+v err=%v", foundByState, err)
	}
	if err := st2.CompleteLoginSession(sess.ID, u1.ID, u1Again.GitHubLogin, tok); err != nil {
		t.Fatalf("CompleteLoginSession: %v", err)
	}
	completed, err := st2.GetLoginSession(sess.ID)
	if err != nil || completed.Status != "completed" || completed.RawToken != tok {
		t.Fatalf("unexpected completed session: %+v err=%v", completed, err)
	}
}
