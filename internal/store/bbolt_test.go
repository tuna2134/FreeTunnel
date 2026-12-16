package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreIndependentAdminsMultiTokensAndDomains(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "freetunnel.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// 1. Independent Admin accounts (username + bcrypt password + session token TTL).
	if _, err := st.UpsertAdmin("rootadmin", "short"); err == nil {
		t.Fatalf("expected error for <8 char admin password")
	}
	admin, err := st.UpsertAdmin("rootadmin", "super-secret-pass-1")
	if err != nil || admin.Username != "rootadmin" {
		t.Fatalf("UpsertAdmin: %+v err=%v", admin, err)
	}
	if _, err := st.AuthenticateAdminPassword("rootadmin", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}
	if _, err := st.AuthenticateAdminPassword("rootadmin", "super-secret-pass-1"); err != nil {
		t.Fatalf("AuthenticateAdminPassword valid failed: %v", err)
	}

	adminTok, _, err := st.CreateAdminToken("rootadmin", "cli", 1*time.Hour)
	if err != nil {
		t.Fatalf("CreateAdminToken: %v", err)
	}
	if a, _, err := st.AuthenticateAdminToken(adminTok); err != nil || a.Username != "rootadmin" {
		t.Fatalf("AuthenticateAdminToken failed: %+v err=%v", a, err)
	}

	// Password rotation revokes prior admin session tokens.
	if err := st.UpdateAdminPassword("rootadmin", "new-secret-pass-2"); err != nil {
		t.Fatalf("UpdateAdminPassword: %v", err)
	}
	if _, _, err := st.AuthenticateAdminToken(adminTok); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected old admin token revoked on password change, got %v", err)
	}
	if _, err := st.AuthenticateAdminPassword("rootadmin", "new-secret-pass-2"); err != nil {
		t.Fatalf("AuthenticateAdminPassword with new password failed: %v", err)
	}

	// 2. Regular GitHub users & multi-token management with TTL.
	u1, err := st.UpsertGitHubUser(1001, "octocat", "The Octocat", "octo@example.com", "")
	if err != nil {
		t.Fatalf("UpsertGitHubUser u1: %v", err)
	}
	u2, err := st.UpsertGitHubUser(2002, "bob", "Bob", "", "")
	if err != nil {
		t.Fatalf("UpsertGitHubUser u2: %v", err)
	}

	tokLong, metaLong, err := st.CreateAPIToken(u1.ID, "laptop", 24*time.Hour)
	if err != nil {
		t.Fatalf("CreateAPIToken long: %v", err)
	}
	tokShort, _, err := st.CreateAPIToken(u1.ID, "short-lived", 80*time.Millisecond)
	if err != nil {
		t.Fatalf("CreateAPIToken short: %v", err)
	}
	tokNever, metaNever, err := st.CreateAPIToken(u1.ID, "never-exp", 0)
	if err != nil || metaNever.ExpiresAt != nil {
		t.Fatalf("CreateAPIToken never: meta=%+v err=%v", metaNever, err)
	}

	listed, err := st.ListUserTokens(u1.ID)
	if err != nil || len(listed) != 3 {
		t.Fatalf("expected 3 tokens for u1, got %d err=%v", len(listed), err)
	}

	// Wait for short-lived token to expire.
	time.Sleep(120 * time.Millisecond)
	if _, _, err := st.AuthenticateToken(tokShort); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired for short-lived token, got %v", err)
	}

	// u2 cannot revoke u1's token.
	if err := st.RevokeUserTokenByID(u2.ID, metaLong.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when revoking another user's token, got %v", err)
	}
	// u1 revokes metaLong; tokNever remains valid.
	if err := st.RevokeUserTokenByID(u1.ID, metaLong.ID); err != nil {
		t.Fatalf("RevokeUserTokenByID: %v", err)
	}
	if _, _, err := st.AuthenticateToken(tokLong); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected revoked token to fail, got %v", err)
	}
	if u, _, err := st.AuthenticateToken(tokNever); err != nil || u.ID != u1.ID {
		t.Fatalf("expected never-exp token still valid, got u=%+v err=%v", u, err)
	}

	// 3. Domain ownership (TXT challenge) & durability across bbolt reopen.
	ch, err := st.GetOrCreateDomainChallenge(u1.ID, "app.example.com")
	if err != nil {
		t.Fatalf("GetOrCreateDomainChallenge: %v", err)
	}
	if ch.TXTHost != "_freetunnel.app.example.com" || ch.TXTValue != "freetunnel-verify="+ch.Token {
		t.Fatalf("unexpected TXT challenge: %+v", ch)
	}
	if _, err := st.MarkDomainVerified(u1.ID, "app.example.com", ch.TXTHost, ch.TXTValue); err != nil {
		t.Fatalf("MarkDomainVerified: %v", err)
	}
	if _, err := st.GetOrCreateDomainChallenge(u2.ID, "app.example.com"); !errors.Is(err, ErrDomainOwnedByOthers) {
		t.Fatalf("expected ErrDomainOwnedByOthers, got %v", err)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer st2.Close()

	if _, err := st2.AuthenticateAdminPassword("rootadmin", "new-secret-pass-2"); err != nil {
		t.Fatalf("admin password auth failed after reopen: %v", err)
	}
	if u, _, err := st2.AuthenticateToken(tokNever); err != nil || u.ID != u1.ID {
		t.Fatalf("user token auth failed after reopen: %+v err=%v", u, err)
	}
}
