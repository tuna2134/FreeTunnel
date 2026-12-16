package api

import "time"

// DomainVerificationStatus describes verification state and required CNAME instructions for a domain.
type DomainVerificationStatus struct {
	Domain          string `json:"domain"`
	Verified        bool   `json:"verified"`
	AlreadyVerified bool   `json:"already_verified,omitempty"`
	Conflict        bool   `json:"conflict,omitempty"`
	CNAMEHost       string `json:"cname_host,omitempty"`
	CNAMETarget     string `json:"cname_target,omitempty"`
	ObservedCNAME   string `json:"observed_cname,omitempty"`
	Message         string `json:"message,omitempty"`
}

// TunnelInfo is a public-safe snapshot of a live tunnel session running on a Tunnel Server node.
type TunnelInfo struct {
	ID          string    `json:"id"`
	NodeID      string    `json:"node_id,omitempty"`
	UserID      string    `json:"user_id"`
	GitHubLogin string    `json:"github_login"`
	Domains     []string  `json:"domains"`
	ConnectedAt time.Time `json:"connected_at"`
}

// NodeInfo describes a Tunnel Server node connected to the Controller over gRPC.
type NodeInfo struct {
	NodeID          string    `json:"node_id"`
	TunnelPublicURL string    `json:"tunnel_public_url,omitempty"`
	ConnectedAt     time.Time `json:"connected_at"`
}
