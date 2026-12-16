package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultGitHubAuthorizeURL = "https://github.com/login/oauth/authorize"
	DefaultGitHubTokenURL     = "https://github.com/login/oauth/access_token"
	DefaultGitHubAPIBaseURL   = "https://api.github.com"
)

// GitHubUser holds the profile returned by GitHub's /user endpoint.
type GitHubUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	AvatarURL string `json:"avatar_url"`
}

// GitHubClient handles GitHub OAuth code exchange and user profile lookups.
type GitHubClient struct {
	ClientID     string
	ClientSecret string
	AuthorizeURL string
	TokenURL     string
	APIBaseURL   string
	HTTPClient   *http.Client
}

// NewGitHubClient creates a GitHubClient with sensible defaults.
func NewGitHubClient(clientID, clientSecret string) *GitHubClient {
	return &GitHubClient{
		ClientID:     strings.TrimSpace(clientID),
		ClientSecret: strings.TrimSpace(clientSecret),
		AuthorizeURL: DefaultGitHubAuthorizeURL,
		TokenURL:     DefaultGitHubTokenURL,
		APIBaseURL:   DefaultGitHubAPIBaseURL,
		HTTPClient:   &http.Client{Timeout: 15 * time.Second},
	}
}

// OAuthConfigured reports whether GitHub OAuth App credentials are set.
func (c *GitHubClient) OAuthConfigured() bool {
	return c != nil && c.ClientID != "" && c.ClientSecret != ""
}

// BuildAuthorizeURL returns the GitHub OAuth authorization redirect URL.
func (c *GitHubClient) BuildAuthorizeURL(state, redirectURI string) (string, error) {
	if !c.OAuthConfigured() {
		return "", fmt.Errorf("GitHub OAuth is not configured on the server (set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET)")
	}
	u, err := url.Parse(c.AuthorizeURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("client_id", c.ClientID)
	q.Set("state", state)
	q.Set("scope", "read:user user:email")
	if redirectURI != "" {
		q.Set("redirect_uri", redirectURI)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeCode exchanges an OAuth authorization code for a GitHub access token.
func (c *GitHubClient) ExchangeCode(ctx context.Context, code, redirectURI string) (string, error) {
	if !c.OAuthConfigured() {
		return "", fmt.Errorf("GitHub OAuth is not configured on the server")
	}
	form := url.Values{}
	form.Set("client_id", c.ClientID)
	form.Set("client_secret", c.ClientSecret)
	form.Set("code", code)
	if redirectURI != "" {
		form.Set("redirect_uri", redirectURI)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("exchange GitHub OAuth code: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("GitHub token endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decode GitHub token response: %w", err)
	}
	if parsed.Error != "" {
		return "", fmt.Errorf("GitHub OAuth error (%s): %s", parsed.Error, parsed.ErrorDescription)
	}
	if parsed.AccessToken == "" {
		return "", fmt.Errorf("GitHub OAuth response did not include access_token")
	}
	return parsed.AccessToken, nil
}

// FetchUser retrieves the authenticated GitHub user profile using a GitHub access token or PAT.
func (c *GitHubClient) FetchUser(ctx context.Context, accessToken string) (*GitHubUser, error) {
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return nil, fmt.Errorf("GitHub access token is empty")
	}

	endpoint := strings.TrimRight(c.APIBaseURL, "/") + "/user"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "FreeTunnel/1.0")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch GitHub user: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("GitHub rejected credentials (401 Unauthorized)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GitHub /user returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var user GitHubUser
	if err := json.Unmarshal(body, &user); err != nil {
		return nil, fmt.Errorf("decode GitHub user: %w", err)
	}
	if user.ID <= 0 || user.Login == "" {
		return nil, fmt.Errorf("invalid GitHub user payload")
	}

	// Best-effort lookup of primary verified email when /user omits email (common for private emails).
	if user.Email == "" {
		if email, err := c.fetchPrimaryEmail(ctx, accessToken); err == nil && email != "" {
			user.Email = email
		}
	}

	return &user, nil
}

func (c *GitHubClient) fetchPrimaryEmail(ctx context.Context, accessToken string) (string, error) {
	endpoint := strings.TrimRight(c.APIBaseURL, "/") + "/user/emails"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "FreeTunnel/1.0")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&emails); err != nil {
		return "", err
	}
	for _, e := range emails {
		if e.Primary && e.Verified && e.Email != "" {
			return e.Email, nil
		}
	}
	for _, e := range emails {
		if e.Verified && e.Email != "" {
			return e.Email, nil
		}
	}
	return "", nil
}

func (c *GitHubClient) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}
