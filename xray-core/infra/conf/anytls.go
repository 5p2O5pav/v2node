package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/anytls"
	"google.golang.org/protobuf/proto"
)

// AnyTLSUser is a single user entry
// For ANYTLS, only password is required; level/email optional.
type AnyTLSUser struct {
	Password string `json:"password"`
	Level    byte   `json:"level"`
	Email    string `json:"email"`
}

type AnyTLSFallbackConfig struct {
	Enabled   bool   `json:"enabled"`
	Mode      string `json:"mode"`
	StaticDir string `json:"staticDir"`
	Index     string `json:"index"`
	LocalAddr string `json:"localAddr"`
}

type AnyTLSServerConfig struct {
	Users []*AnyTLSUser `json:"users"`
	// Easier authoring: accept padding scheme as lines and join internally
	PaddingScheme           []string              `json:"paddingScheme"`
	Fallback                *AnyTLSFallbackConfig `json:"fallback"`
	MaxStreamsPerSession    uint32                `json:"maxStreamsPerSession"`
	MaxStreamQueueBytes     uint64                `json:"maxStreamQueueBytes"`
	MaxSessionBufferedBytes uint64                `json:"maxSessionBufferedBytes"`
	MaxOutboundQueueBytes   uint64                `json:"maxOutboundQueueBytes"`
	MaxQueueItems           uint32                `json:"maxQueueItems"`
	GlobalBufferBytes       uint64                `json:"globalBufferBytes"`
	UDPIdleTimeout          uint32                `json:"udpIdleTimeout"` // seconds; 0 = default 120
}

func (c *AnyTLSServerConfig) Build() (proto.Message, error) {
	cfg := &anytls.ServerConfig{
		Users:                   make([]*protocol.User, 0, len(c.Users)),
		MaxStreamsPerSession:    c.MaxStreamsPerSession,
		MaxStreamQueueBytes:     c.MaxStreamQueueBytes,
		MaxSessionBufferedBytes: c.MaxSessionBufferedBytes,
		MaxOutboundQueueBytes:   c.MaxOutboundQueueBytes,
		MaxQueueItems:           c.MaxQueueItems,
		GlobalBufferBytes:       c.GlobalBufferBytes,
		UdpIdleTimeout:          c.UDPIdleTimeout,
	}
	if len(c.PaddingScheme) > 0 {
		cfg.PaddingScheme = strings.Join(c.PaddingScheme, "\n")
	}
	if c.Fallback != nil {
		cfg.Fallback = &anytls.FallbackConfig{
			Enabled:   c.Fallback.Enabled,
			Mode:      c.Fallback.Mode,
			StaticDir: c.Fallback.StaticDir,
			Index:     c.Fallback.Index,
			LocalAddr: c.Fallback.LocalAddr,
		}
	}
	for _, u := range c.Users {
		if u.Password == "" {
			return nil, errors.New("ANYTLS: user password required")
		}
		cfg.Users = append(cfg.Users, &protocol.User{
			Level: uint32(u.Level),
			Email: u.Email,
			Account: serial.ToTypedMessage(&anytls.Account{
				Password: u.Password,
			}),
		})
	}
	return cfg, nil
}

type AnyTLSClientConfig struct {
	Address                  *Address `json:"address"`
	Port                     uint16   `json:"port"`
	Email                    string   `json:"email"`
	Password                 string   `json:"password"`
	Level                    uint32   `json:"level"`
	IdleSessionCheckInterval uint32   `json:"idleSessionCheckInterval"` // seconds
	IdleSessionTimeout       uint32   `json:"idleSessionTimeout"`       // seconds
	MinIdleSession           int      `json:"minIdleSession"`
	MaxStreamsPerSession     uint32   `json:"maxStreamsPerSession"`
	MaxStreamQueueBytes      uint64   `json:"maxStreamQueueBytes"`
	MaxSessionBufferedBytes  uint64   `json:"maxSessionBufferedBytes"`
	MaxOutboundQueueBytes    uint64   `json:"maxOutboundQueueBytes"`
	MaxQueueItems            uint32   `json:"maxQueueItems"`
	GlobalBufferBytes        uint64   `json:"globalBufferBytes"`
	UDPIdleTimeout           uint32   `json:"udpIdleTimeout"` // seconds; 0 = default 120
}

func (c *AnyTLSClientConfig) Build() (proto.Message, error) {
	if c.Address == nil {
		return nil, errors.New("ANYTLS: server address is required")
	}
	if c.Password == "" {
		return nil, errors.New("ANYTLS: password is required")
	}

	cfg := &anytls.ClientConfig{
		Server: &protocol.ServerEndpoint{
			Address: c.Address.Build(),
			Port:    uint32(c.Port),
			User: &protocol.User{
				Level: c.Level,
				Email: c.Email,
				Account: serial.ToTypedMessage(&anytls.Account{
					Password: c.Password,
				}),
			},
		},
		IdleSessionCheckInterval: c.IdleSessionCheckInterval,
		IdleSessionTimeout:       c.IdleSessionTimeout,
		MaxStreamsPerSession:     c.MaxStreamsPerSession,
		MaxStreamQueueBytes:      c.MaxStreamQueueBytes,
		MaxSessionBufferedBytes:  c.MaxSessionBufferedBytes,
		MaxOutboundQueueBytes:    c.MaxOutboundQueueBytes,
		MaxQueueItems:            c.MaxQueueItems,
		GlobalBufferBytes:        c.GlobalBufferBytes,
		UdpIdleTimeout:           c.UDPIdleTimeout,
	}
	if c.MinIdleSession < 0 {
		return nil, errors.New("ANYTLS: minIdleSession must be non-negative")
	}
	cfg.MinIdleSession = uint32(c.MinIdleSession)

	return cfg, nil
}
