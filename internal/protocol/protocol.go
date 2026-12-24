// Package protocol defines the channel interface every VPN protocol in
// OneForLink is expected to satisfy, so new protocols (EasyConnect today,
// others later) plug into the same routing, proxy and UI plumbing instead
// of growing one-off paths.
//
// A channel owns a set of destinations (OwnsTarget): configured subnets
// and/or resources the server pushed after login. The service dialer asks
// each connected channel in priority order and falls back to the aTrust
// engine for everything else.
package protocol

import (
	"context"
	"net"
	"time"
)

// Snapshot is a protocol-agnostic status view for the UI and tray.
type Snapshot struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	State     string    `json:"state"` // stopped|connecting|connected|disconnecting|error|not-installed
	Message   string    `json:"message"`
	Connected bool      `json:"connected"`
	VirtualIP string    `json:"virtualIP,omitempty"`
	Server    string    `json:"server,omitempty"`
	Username  string    `json:"username,omitempty"`
	Mode      string    `json:"mode,omitempty"` // tun|proxy
	Since     time.Time `json:"since,omitempty"`
}

// Channel is one VPN protocol tunnel.
type Channel interface {
	// ID is the stable machine name, e.g. "easyconnect".
	ID() string
	// Name is the display name, e.g. "EasyConnect".
	Name() string
	Connected() bool
	// OwnsTarget reports whether host (IP literal or hostname) belongs to
	// this channel's configured subnets or server-pushed resources.
	OwnsTarget(host string) bool
	// DialContext dials addr through the tunnel.
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Connect(ctx context.Context) error
	Disconnect(ctx context.Context) error
	Snapshot() Snapshot
}
