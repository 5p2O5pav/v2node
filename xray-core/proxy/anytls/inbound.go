package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	sessionctx "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type Server struct {
	policyManager policy.Manager
	// lock-free read via atomic snapshot; writers use wmu and COW
	store atomic.Value // *userStoreSnapshot
	wmu   sync.Mutex
	// coalesced updates
	pendingAdds    map[string]*protocol.MemoryUser
	pendingRemoves map[string]struct{}
	pendingMu      sync.Mutex
	updateCh       chan struct{}
	stopCh         chan struct{}
	closeOnce      sync.Once
	debounce       time.Duration
	paddingScheme  string
	limits         Limits
	budget         *memoryBudget
	fallback       *fallbackHandler
}

func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	v := core.MustFromContext(ctx)
	s := &Server{
		policyManager:  v.GetFeature(policy.ManagerType()).(policy.Manager),
		updateCh:       make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
		debounce:       200 * time.Millisecond,
		pendingAdds:    make(map[string]*protocol.MemoryUser),
		pendingRemoves: make(map[string]struct{}),
		paddingScheme:  config.PaddingScheme,
		limits: Limits{
			MaxStreamsPerSession:    int(config.GetMaxStreamsPerSession()),
			MaxStreamQueueBytes:     int64(config.GetMaxStreamQueueBytes()),
			MaxSessionBufferedBytes: int64(config.GetMaxSessionBufferedBytes()),
			MaxOutboundQueueBytes:   int64(config.GetMaxOutboundQueueBytes()),
			MaxQueueItems:           int(config.GetMaxQueueItems()),
			UDPIdleTimeout:          time.Duration(config.GetUdpIdleTimeout()) * time.Second,
		},
		budget: newGlobalBudget(config.GetGlobalBufferBytes()),
	}
	if config.Fallback != nil && config.Fallback.Enabled {
		fallback, err := newFallbackHandler(config.Fallback)
		if err != nil {
			return nil, err
		}
		s.fallback = fallback
	}
	users := make(map[[32]byte]*protocol.MemoryUser)
	emailIndex := make(map[string][32]byte)
	for _, u := range config.Users {
		mu, err := u.ToMemoryUser()
		if err != nil {
			return nil, errors.New("anytls: bad user").Base(err)
		}
		acc, ok := mu.Account.(*MemoryAccount)
		if !ok {
			return nil, errors.New("anytls: user account type")
		}
		sum := sha256.Sum256([]byte(acc.Password))
		users[sum] = mu
		emailIndex[mu.Email] = sum
	}
	s.store.Store(&userStoreSnapshot{users: users, emailIndex: emailIndex})
	// start updater loop
	go s.userUpdaterLoop()
	return s, nil
}

func (s *Server) Network() []xnet.Network {
	return []xnet.Network{xnet.Network_TCP, xnet.Network_UNIX}
}

// PreTLSSniffFilter returns a raw connection filter for v2node's TCP listener
// when Web fallback is enabled. It classifies plaintext HTTP and unknown
// connections before the TLS wrapper runs.
func (s *Server) PreTLSSniffFilter() func(xnet.Conn) (xnet.Conn, bool) {
	if s.fallback == nil {
		return nil
	}
	return preTLSSniff
}

func (s *Server) matchesAuthPrefix(prefix []byte) bool {
	if len(prefix) < 34 {
		return false
	}
	var sum [32]byte
	copy(sum[:], prefix[:32])
	return s.loadStore().users[sum] != nil
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() { close(s.stopCh) })
	return nil
}

func (s *Server) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	sessPol := s.policyManager.ForLevel(0)
	_ = conn.SetReadDeadline(time.Now().Add(sessPol.Timeouts.Handshake))

	var prefix []byte
	var brConn xnet.Conn = conn
	if s.fallback != nil {
		var err error
		prefix, err = readInitialPrefix(conn, s.matchesAuthPrefix)
		if err != nil {
			return errors.New("anytls: read auth").Base(err)
		}
		if !s.matchesAuthPrefix(prefix) {
			_ = conn.SetReadDeadline(time.Time{})
			return s.fallback.Handle(conn, prefix)
		}
		brConn = &prefixedConn{Conn: conn, prefix: prefix}
	}

	sess := &session{
		isClient:       false,
		server:         s,
		conn:           conn,
		br:             &buf.BufferedReader{Reader: buf.NewReader(brConn)},
		bw:             buf.NewBufferedWriter(buf.NewWriter(conn)),
		streams:        make(map[uint32]*stream),
		dispatcher:     dispatcher,
		connectionIdle: sessPol.Timeouts.ConnectionIdle,
	}
	sess.fw = newFrameWriter(sess.bw)
	sess.peerVersion.Store(1)
	sess.globalBudget = s.budget
	sess.initResources(s.limits)
	defer sess.close(nil)

	// auth header: 32B sha256(password) + 2B padlen
	var h [34]byte
	if _, err := io.ReadFull(sess.br, h[:]); err != nil {
		return errors.New("anytls: read auth").Base(err)
	}

	var sum [32]byte
	copy(sum[:], h[:32])
	snap := s.loadStore()
	user := snap.users[sum]
	if user == nil {
		authErr := errors.New("anytls: invalid user")
		log.Record(&log.AccessMessage{From: conn.RemoteAddr(), Status: log.AccessRejected, Reason: authErr})
		return authErr
	}

	padlen := binary.BigEndian.Uint16(h[32:34])
	if padlen > 0 {
		if err := discardBytes(sess.br, int(padlen)); err != nil {
			paddingErr := errors.New("anytls: read padding0").Base(err)
			log.Record(&log.AccessMessage{From: conn.RemoteAddr(), Status: log.AccessRejected, Reason: paddingErr, Email: user.Email})
			return paddingErr
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	inb := sessionctx.InboundFromContext(ctx)
	inb.Name = protocolName
	inb.User = user
	inb.CanSpliceCopy = 3
	switch conn.(type) {
	case *tls.Conn, *reality.Conn:
	default:
		sess.noTLS = true
	}

	sess.lastReadTime = time.Now()
	sess.br.Reader = &serverIdleReader{Reader: sess.br.Reader, session: sess}
	idleStop := make(chan struct{})
	defer close(idleStop)
	go sess.outboundLoop()
	go sess.watchServerIdle(ctx, idleStop)

	return sess.readLoop(ctx)
}
