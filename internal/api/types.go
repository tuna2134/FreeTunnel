package api

import "time"

// DomainVerificationStatus describes TXT verification state and CNAME routing target for a domain.
type DomainVerificationStatus struct {
	Domain          string   `json:"domain"`
	Verified        bool     `json:"verified"`
	AlreadyVerified bool     `json:"already_verified,omitempty"`
	Conflict        bool     `json:"conflict,omitempty"`
	TXTHost         string   `json:"txt_host,omitempty"`
	TXTValue        string   `json:"txt_value,omitempty"`
	ObservedTXT     []string `json:"observed_txt,omitempty"`
	CNAMEDomain     string   `json:"cname_domain,omitempty"`
	Message         string   `json:"message,omitempty"`
}

// TunnelInfo is a public-safe snapshot of a live tunnel session running on a Tunnel Server node.
type TunnelInfo struct {
	ID          string    `json:"id"`
	NodeID      string    `json:"node_id,omitempty"`
	UserID      string    `json:"user_id"`
	GitHubLogin string    `json:"github_login"`
	TokenID     string    `json:"token_id,omitempty"`
	Domains     []string  `json:"domains"`
	ConnectedAt time.Time `json:"connected_at"`
}

// NodeInfo describes a Tunnel Server node connected to the Controller over gRPC.
type NodeInfo struct {
	NodeID            string    `json:"node_id"`
	TunnelPublicURL   string    `json:"tunnel_public_url,omitempty"`
	GRPCAdvertiseAddr string    `json:"grpc_advertise_addr,omitempty"`
	CNAMEDomain       string    `json:"cname_domain,omitempty"`
	ActiveTunnels     int       `json:"active_tunnels"`
	ConnectedAt       time.Time `json:"connected_at"`
	LastHeartbeatAt   time.Time `json:"last_heartbeat_at,omitempty"`
}

// TunnelServerEndpoint describes a Tunnel Server candidate returned to CLI clients for load balancing & failover.
type TunnelServerEndpoint struct {
	NodeID        string `json:"node_id"`
	URL           string `json:"url"`
	CNAMEDomain   string `json:"cname_domain,omitempty"`
	ActiveTunnels int    `json:"active_tunnels"`
}

// TokenInfo describes a regular user's API token without exposing the secret or hash.
type TokenInfo struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	TokenHint  string     `json:"token_hint,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt time.Time  `json:"last_used_at,omitempty"`
	Expired    bool       `json:"expired"`
	Current    bool       `json:"current,omitempty"`
}

// AdminPrincipal identifies the currently authenticated administrator.
type AdminPrincipal struct {
	Username   string     `json:"username"`
	AuthMethod string     `json:"auth_method"` // "admin_key" or "password_session"
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}
