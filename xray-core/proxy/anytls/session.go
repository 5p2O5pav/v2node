package anytls

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/anytls/singbridge"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	serverPaddingBudgetBytes = 64 << 10
	serverPaddingSizeIndex   = 2
)

type session struct {
	isClient bool
	conn     stat.Connection
	br       *buf.BufferedReader
	bw       *buf.BufferedWriter
	fw       *frameWriter

	// Session output is written only by outboundLoop.
	outq *memoryQueue

	streamsMu sync.Mutex
	streams   map[uint32]*stream

	peerVersion atomic.Uint32
	closeOnce   sync.Once
	closed      atomic.Bool
	closeDone   chan struct{}
	closeErrMu  sync.Mutex
	closeErr    error
	seq         uint64

	server              *Server
	dispatcher          routing.Dispatcher
	handshakeDone       bool
	clientPaddingMD5    string
	clientServerPadding bool
	serverPaddingBudget int64
	noTLS               bool
	idleMu              sync.Mutex
	lastReadTime        time.Time
	connectionIdle      time.Duration

	client       *Client
	nextSID      atomic.Uint32
	pktCounter   atomic.Uint32
	settingsSent bool
	openMu       sync.Mutex

	schemeMu      sync.RWMutex
	paddingScheme *paddingScheme

	synAckMu sync.Mutex
	synAckCh map[uint32]chan error

	activeStreams atomic.Int32
	idleSinceNano atomic.Int64
	inIdlePool    atomic.Bool
	dieHook       func()

	limits       Limits
	globalBudget *memoryBudget
	memMu        sync.Mutex
	memLimit     int64
	memUsed      int64
}

type outboundKind uint8

const (
	outboundFrame outboundKind = iota
	outboundPSH
	outboundRawPacket
)

type outboundItem struct {
	kind    outboundKind
	cmd     byte
	sid     uint32
	body    []byte
	payload buf.MultiBuffer
	pad     bool
	n       int64
}

func (i *outboundItem) queueSize() int64 { return i.n }

func (i *outboundItem) drop() {
	if i.payload != nil {
		i.payload = buf.ReleaseMulti(i.payload)
	}
}

func (s *session) initResources(limits Limits) {
	s.limits = limits.withDefaults()
	s.serverPaddingBudget = serverPaddingBudgetBytes
	s.memLimit = s.limits.MaxSessionBufferedBytes
	if s.globalBudget == nil {
		s.globalBudget = sharedBufferBudget
	}
	s.closeDone = make(chan struct{})
	if s.streams == nil {
		s.streams = make(map[uint32]*stream)
	}
	if s.synAckCh == nil {
		s.synAckCh = make(map[uint32]chan error)
	}
	s.outq = newMemoryQueue(
		s.limits.MaxOutboundQueueBytes,
		s.limits.MaxQueueItems,
		s.reserveMemory,
		s.releaseMemory,
	)
}

func (s *session) reserveMemory(n int64) bool {
	if n <= 0 {
		return true
	}
	s.memMu.Lock()
	if s.memLimit > 0 && s.memUsed+n > s.memLimit {
		s.memMu.Unlock()
		return false
	}
	if s.globalBudget != nil && !s.globalBudget.tryReserve(n) {
		s.memMu.Unlock()
		return false
	}
	s.memUsed += n
	s.memMu.Unlock()
	return true
}

func (s *session) memoryUsed() int64 {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	return s.memUsed
}

func (s *session) releaseMemory(n int64) {
	if n <= 0 {
		return
	}
	s.memMu.Lock()
	s.memUsed -= n
	if s.memUsed < 0 {
		s.memUsed = 0
	}
	s.memMu.Unlock()
	if s.globalBudget != nil {
		s.globalBudget.release(n)
	}
	if s.outq != nil {
		s.outq.wakeSpace()
	}
}

const serverHeartbeatTimeout = 30 * time.Second

type serverIdleReader struct {
	buf.Reader
	session *session
}

func (r *serverIdleReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if !mb.IsEmpty() {
		r.session.idleMu.Lock()
		r.session.lastReadTime = time.Now()
		r.session.idleMu.Unlock()
	}
	return mb, err
}

func (s *session) watchServerIdle(ctx context.Context, stop <-chan struct{}) {
	if s.connectionIdle <= 0 {
		return
	}
	timer := time.NewTimer(s.connectionIdle)
	defer timer.Stop()
	var probeReadTime time.Time
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			s.close(ctx.Err())
			return
		case <-timer.C:
			s.idleMu.Lock()
			lastRead := s.lastReadTime
			s.idleMu.Unlock()
			if !probeReadTime.IsZero() && lastRead.Equal(probeReadTime) {
				s.close(errors.New("anytls: heartbeat timeout"))
				return
			}
			probeReadTime = time.Time{}
			if remaining := s.connectionIdle - time.Since(lastRead); remaining > 0 {
				timer.Reset(remaining)
				continue
			}
			probeReadTime = lastRead
			timer.Reset(serverHeartbeatTimeout)
			if err := s.sendFrame(newFrame(cmdHeartRequest, 0)); err != nil {
				return
			}
		}
	}
}

func (s *session) isClosed() bool {
	return s.closed.Load()
}

func (s *session) closeError() error {
	s.closeErrMu.Lock()
	defer s.closeErrMu.Unlock()
	return s.closeErr
}

func (s *session) close(err error) {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.closeErrMu.Lock()
		s.closeErr = err
		s.closeErrMu.Unlock()
		close(s.closeDone)
		_ = s.conn.Close()

		if s.outq != nil {
			s.outq.close()
		}

		s.streamsMu.Lock()
		streams := make([]*stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint32]*stream)
		s.streamsMu.Unlock()

		for _, st := range streams {
			st.close(err)
		}
		if s.dieHook != nil {
			s.dieHook()
		}
	})
}

func (s *session) lookupStream(sid uint32) *stream {
	s.streamsMu.Lock()
	st := s.streams[sid]
	s.streamsMu.Unlock()
	return st
}

func (s *session) removeStream(st *stream) bool {
	s.streamsMu.Lock()
	if s.streams[st.sid] != st {
		s.streamsMu.Unlock()
		return false
	}
	delete(s.streams, st.sid)
	s.streamsMu.Unlock()
	if s.isClient {
		s.activeStreams.Add(-1)
	}
	return true
}

func (s *session) terminateStream(st *stream, err error, sendFIN bool) {
	if st == nil {
		return
	}
	removed := s.removeStream(st)
	if removed && sendFIN && !s.isClosed() {
		if ferr := s.sendFrame(newFrame(cmdFIN, st.sid)); ferr != nil && err == nil {
			err = ferr
		}
	}
	st.close(err)
}

func (s *session) registerClientStream(st *stream) bool {
	s.streamsMu.Lock()
	if s.isClosed() || len(s.streams) >= s.limits.MaxStreamsPerSession {
		s.streamsMu.Unlock()
		return false
	}
	if _, exists := s.streams[st.sid]; exists {
		s.streamsMu.Unlock()
		return false
	}
	s.streams[st.sid] = st
	if s.isClient {
		s.activeStreams.Add(1)
	}
	s.streamsMu.Unlock()
	s.inIdlePool.Store(false)
	return true
}

func (s *session) resolveSynAck(sid uint32, err error) {
	s.synAckMu.Lock()
	ch := s.synAckCh[sid]
	delete(s.synAckCh, sid)
	s.synAckMu.Unlock()
	if ch != nil {
		select {
		case ch <- err:
		default:
		}
	}
}

func (s *session) handleSYN(sid uint32) {
	var reject string
	s.streamsMu.Lock()
	if s.isClosed() {
		s.streamsMu.Unlock()
		return
	}
	if _, exists := s.streams[sid]; exists {
		s.streamsMu.Unlock()
		return
	}
	if len(s.streams) >= s.limits.MaxStreamsPerSession {
		reject = "anytls: too many streams"
	} else {
		s.streams[sid] = newStream(sid, nil, s)
	}
	s.streamsMu.Unlock()
	if reject != "" {
		_ = s.sendFrame(&frame{cmd: cmdSYNACK, sid: sid, data: []byte(reject)})
	}
}

func (s *session) initializeServerStream(ctx context.Context, st *stream, body buf.MultiBuffer) {
	var first *buf.Buffer
	body, first = buf.SplitFirst(body)
	if first == nil {
		s.rejectNewStream(st, "anytls: missing destination address in PSH")
		return
	}
	addr, err := M.SocksaddrSerializer.ReadAddrPort(first)
	if err != nil {
		first.Release()
		buf.ReleaseMulti(body)
		s.rejectNewStream(st, "anytls: invalid destination address")
		return
	}
	if !first.IsEmpty() {
		body = append(buf.MultiBuffer{first}, body...)
	} else {
		first.Release()
	}
	dest, err := singbridge.ToDestination(addr, net.Network_TCP)
	if err != nil {
		buf.ReleaseMulti(body)
		s.rejectNewStream(st, "anytls: invalid destination")
		return
	}
	st.initialized = true

	if dest.Address.String() == "sp.v2.udp-over-tcp.arpa" {
		st.isUDP = true
		if !body.IsEmpty() {
			item := newStreamItem(body)
			if !st.queue.tryPush(item) {
				item.drop()
				s.rejectNewStream(st, "anytls: UDP input queue full")
				return
			}
		}
		st.startUDPIdleWatch()
		go s.runServerUDPStream(ctx, st)
		return
	}
	if strings.Contains(dest.Address.String(), "udp-over-tcp.arpa") {
		buf.ReleaseMulti(body)
		s.rejectNewStream(st, "anytls: unsupported UDP destination")
		return
	}
	if !body.IsEmpty() {
		item := newStreamItem(body)
		if !st.queue.tryPush(item) {
			item.drop()
			s.rejectNewStream(st, "anytls: stream buffer full")
			return
		}
	}
	go s.runServerTCPStream(ctx, st, dest)
}

func (s *session) handlePSH(ctx context.Context, sid uint32, body buf.MultiBuffer) {
	st := s.lookupStream(sid)
	if st == nil {
		buf.ReleaseMulti(body)
		return
	}
	if !st.initialized {
		if s.isClient {
			buf.ReleaseMulti(body)
			return
		}
		s.initializeServerStream(ctx, st, body)
		return
	}
	if st.isUDP {
		st.touchUDPActive()
	}
	item := newStreamItem(body)
	if st.queue.tryPush(item) {
		return
	}
	item.drop()
	if st.isUDP {
		// UDP is lossy: dropping an overflowing datagram is allowed and must
		// never tear down the session or other streams.
		return
	}
	s.terminateStream(st, errors.New("anytls: stream queue overflow"), true)
}

func (s *session) enqueueOutbound(item *outboundItem) error {
	if s.isClosed() {
		item.drop()
		return errors.New("anytls: session closed")
	}
	if item.kind == outboundFrame {
		if !s.outq.tryPushControl(item) {
			item.drop()
			err := errors.New("anytls: session control queue full")
			s.close(err)
			return err
		}
		return nil
	}
	if !s.outq.pushData(item) {
		item.drop()
		return errors.New("anytls: session closed")
	}
	return nil
}

func (s *session) sendFrame(f *frame) error {
	if f == nil {
		return nil
	}
	if len(f.data) > maxFramePayload {
		return errors.New("anytls: frame payload too large")
	}
	var body []byte
	if len(f.data) > 0 {
		body = append([]byte(nil), f.data...)
	}
	item := &outboundItem{
		kind: outboundFrame,
		cmd:  f.cmd,
		sid:  f.sid,
		body: body,
		n:    int64(7 + len(body)),
	}
	return s.enqueueOutbound(item)
}

// enqueueStreamData takes ownership of data, including on error.
func (s *session) enqueueStreamData(sid uint32, data buf.MultiBuffer, pad bool) error {
	if data.IsEmpty() {
		return nil
	}
	for !data.IsEmpty() {
		var chunk buf.MultiBuffer
		data, chunk = buf.SplitSize(data, maxFramePayload)
		item := &outboundItem{
			kind:    outboundPSH,
			sid:     sid,
			payload: chunk,
			pad:     pad,
			n:       bufferCapacity(chunk),
		}
		if err := s.enqueueOutbound(item); err != nil {
			buf.ReleaseMulti(data)
			return err
		}
	}
	return nil
}

func (s *session) enqueueRawPacket(frames buf.MultiBuffer, pad bool) error {
	if frames.IsEmpty() {
		return nil
	}
	item := &outboundItem{
		kind:    outboundRawPacket,
		payload: frames,
		pad:     pad,
		n:       bufferCapacity(frames),
	}
	return s.enqueueOutbound(item)
}

func (s *session) currentPaddingScheme() *paddingScheme {
	s.schemeMu.RLock()
	scheme := s.paddingScheme
	s.schemeMu.RUnlock()
	return scheme
}

func (s *session) outboundLoop() {
	for {
		qi, ok := s.outq.pop()
		if !ok {
			return
		}
		item := qi.(*outboundItem)
		err := s.writeOutboundItem(item)
		s.outq.complete(item)
		if err != nil {
			s.close(err)
			return
		}
	}
}

func (s *session) writeOutboundItem(item *outboundItem) error {
	switch item.kind {
	case outboundFrame:
		if err := s.fw.writeFrame(&frame{cmd: item.cmd, sid: item.sid, data: item.body}); err != nil {
			return err
		}
		return s.fw.flush()
	case outboundPSH:
		payload := item.payload
		item.payload = nil
		return s.writePSHFrame(item.sid, payload, item.pad)
	case outboundRawPacket:
		payload := item.payload
		item.payload = nil
		return s.writeRawPacket(payload, item.pad)
	default:
		item.drop()
		return errors.New("anytls: invalid outbound item")
	}
}

func (s *session) writePSHFrame(sid uint32, payload buf.MultiBuffer, pad bool) error {
	if payload.IsEmpty() {
		return nil
	}
	if payload.Len() > maxFramePayload {
		buf.ReleaseMulti(payload)
		return errors.New("anytls: frame payload too large")
	}
	if pad && s.isClient {
		scheme := s.currentPaddingScheme()
		if scheme != nil {
			idx := s.pktCounter.Add(1) - 1
			if idx < scheme.stop {
				hdr := buf.New()
				p := hdr.Extend(7)
				p[0] = cmdPSH
				binary.BigEndian.PutUint32(p[1:5], sid)
				binary.BigEndian.PutUint16(p[5:7], uint16(payload.Len()))
				combined := make(buf.MultiBuffer, 0, len(payload)+1)
				combined = append(combined, hdr)
				combined = append(combined, payload...)
				return s.writePacketWithPadding(idx, combined)
			}
		}
	}
	if pad && !s.isClient && s.clientServerPadding && s.handshakeDone {
		handled, err := s.writeServerResponsePadding(sid, payload)
		if err != nil {
			return err
		}
		if handled {
			return nil
		}
	}
	return s.writePSHUnpadded(sid, payload)
}

func validServerPaddingSizes(sizes []int) bool {
	if len(sizes) == 0 {
		return false
	}
	for _, size := range sizes {
		if size == CheckMark {
			continue
		}
		if size <= 7 || size >= 8192 {
			return false
		}
	}
	return true
}

func (s *session) serverResponsePaddingSizes() []int {
	if scheme := s.currentPaddingScheme(); scheme != nil {
		if sizes := scheme.GenerateRecordPayloadSizes(serverPaddingSizeIndex); validServerPaddingSizes(sizes) {
			return sizes
		}
	}
	if scheme := getDefaultPaddingScheme(); scheme != nil {
		if sizes := scheme.GenerateRecordPayloadSizes(serverPaddingSizeIndex); validServerPaddingSizes(sizes) {
			return sizes
		}
	}
	return nil
}

func estimatePaddingWaste(total int, sizes []int) (int64, bool) {
	remain := total
	var waste int64
	for _, size := range sizes {
		if size == CheckMark {
			if remain == 0 {
				break
			}
			continue
		}
		if size <= 7 || size >= 8192 {
			return 0, false
		}
		if remain > size {
			remain -= size
		} else if remain > 0 {
			if pad := size - remain - 7; pad > 0 {
				waste += int64(pad + 7)
			}
			remain = 0
		} else {
			waste += int64(size + 7)
		}
	}
	return waste, true
}

func (s *session) writeServerResponsePadding(sid uint32, payload buf.MultiBuffer) (bool, error) {
	sizes := s.serverResponsePaddingSizes()
	if len(sizes) == 0 {
		return false, nil
	}
	waste, ok := estimatePaddingWaste(int(7+payload.Len()), sizes)
	if !ok || waste <= 0 || waste > s.serverPaddingBudget {
		return false, nil
	}
	hdr := buf.New()
	p := hdr.Extend(7)
	p[0] = cmdPSH
	binary.BigEndian.PutUint32(p[1:5], sid)
	binary.BigEndian.PutUint16(p[5:7], uint16(payload.Len()))
	combined := make(buf.MultiBuffer, 0, len(payload)+1)
	combined = append(combined, hdr)
	combined = append(combined, payload...)
	if err := s.writePacketWithSizes(combined, sizes); err != nil {
		return true, err
	}
	s.serverPaddingBudget -= waste
	return true, nil
}

func (s *session) writePSHUnpadded(sid uint32, payload buf.MultiBuffer) error {
	var header [7]byte
	header[0] = cmdPSH
	binary.BigEndian.PutUint32(header[1:5], sid)
	binary.BigEndian.PutUint16(header[5:7], uint16(payload.Len()))
	if _, err := s.bw.Write(header[:]); err != nil {
		buf.ReleaseMulti(payload)
		return err
	}
	if err := s.bw.WriteMultiBuffer(payload); err != nil {
		return err
	}
	return s.bw.Flush()
}

func (s *session) writeRawPacket(payload buf.MultiBuffer, pad bool) error {
	if payload.IsEmpty() {
		return nil
	}
	if pad && s.isClient {
		scheme := s.currentPaddingScheme()
		if scheme != nil {
			idx := s.pktCounter.Add(1) - 1
			if idx < scheme.stop {
				return s.writePacketWithPadding(idx, payload)
			}
		}
	}
	if err := s.bw.WriteMultiBuffer(payload); err != nil {
		return err
	}
	return s.bw.Flush()
}

func (s *session) readLoop(ctx context.Context) error {
	var head [7]byte
	for {
		_, err := io.ReadFull(s.br, head[:])
		if err != nil {
			if s.isClosed() {
				return nil
			}
			return err
		}

		cmd := head[0]
		sid := binary.BigEndian.Uint32(head[1:5])
		length := int(binary.BigEndian.Uint16(head[5:7]))
		switch cmd {
		case cmdWaste:
			if length > 0 {
				if err := discardBytes(s.br, length); err != nil {
					return err
				}
			}
		case cmdSettings:
			if s.isClient {
				if length > 0 {
					if err := discardBytes(s.br, length); err != nil {
						return err
					}
				}
				return errors.New("anytls: unexpected cmdSettings from server")
			}
			text, err := readText(s.br, length)
			if err != nil {
				return err
			}
			if s.handshakeDone {
				continue
			}
			if text != "" {
				lines := strings.Split(text, "\n")
				for _, line := range lines {
					if line == "" {
						continue
					}
					kv := strings.SplitN(line, "=", 2)
					if len(kv) != 2 {
						continue
					}
					switch kv[0] {
					case "v":
						if v, err := strconv.Atoi(kv[1]); err == nil {
							s.peerVersion.Store(uint32(byte(v)))
						}
					case "padding-md5":
						s.clientPaddingMD5 = strings.ToLower(kv[1])
					case "server-padding":
						s.clientServerPadding = kv[1] == "1"
					}
				}
			}
			if err := s.sendFrame(&frame{cmd: cmdServerSettings, sid: 0, data: []byte("v=2")}); err != nil {
				return err
			}
			if s.server != nil && s.server.paddingScheme != "" && s.clientPaddingMD5 != "" {
				sum := md5.Sum([]byte(s.server.paddingScheme))
				if strings.ToLower(hex.EncodeToString(sum[:])) != s.clientPaddingMD5 {
					if err := s.sendFrame(&frame{cmd: cmdUpdatePaddingScheme, sid: 0, data: []byte(s.server.paddingScheme)}); err != nil {
						return err
					}
				}
			}
			s.handshakeDone = true
		case cmdHeartRequest:
			if length > 0 {
				if err := discardBytes(s.br, length); err != nil {
					return err
				}
			}
			if err := s.sendFrame(newFrame(cmdHeartResponse, 0)); err != nil {
				return err
			}
		case cmdHeartResponse:
			if length > 0 {
				if err := discardBytes(s.br, length); err != nil {
					return err
				}
			}
		case cmdSYN:
			if s.isClient {
				if length > 0 {
					if err := discardBytes(s.br, length); err != nil {
						return err
					}
				}
				return errors.New("anytls: unexpected SYN from server")
			}
			if !s.handshakeDone {
				alert := newFrame(cmdAlert, 0)
				alert.data = []byte("client did not send its settings")
				_ = s.sendFrame(alert)
				return errors.New("anytls: client did not send its settings")
			}
			if length > 0 {
				if err := discardBytes(s.br, length); err != nil {
					return err
				}
				errors.LogWarning(ctx, "anytls: unexpected data in SYN, streamId=", sid)
				if err := s.sendFrame(&frame{cmd: cmdSYNACK, sid: sid, data: []byte("unexpected syn body")}); err != nil {
					return err
				}
				continue
			}
			s.handleSYN(sid)
		case cmdPSH:
			if length <= 0 {
				if st := s.lookupStream(sid); st != nil {
					s.terminateStream(st, errors.New("anytls: PSH frame with empty payload, streamId=", sid), true)
				}
				continue
			}
			body, err := readMultiBufferExact(s.br, length)
			if err != nil {
				return err
			}
			s.handlePSH(ctx, sid, body)
		case cmdFIN:
			if length > 0 {
				if err := discardBytes(s.br, length); err != nil {
					return err
				}
			}
			if st := s.lookupStream(sid); st != nil {
				s.terminateStream(st, nil, false)
			}
		case cmdSYNACK:
			if !s.isClient {
				if length > 0 {
					if err := discardBytes(s.br, length); err != nil {
						return err
					}
				}
				return errors.New("anytls: unexpected SYNACK from client")
			}
			if length == 0 {
				s.resolveSynAck(sid, nil)
				continue
			}
			bodyText, err := readText(s.br, length)
			if err != nil {
				return err
			}
			errors.LogWarning(ctx, "anytls: stream handshake rejected, streamId=", sid, " err=", bodyText)
			rejectErr := errors.New("anytls: stream handshake rejected: ", bodyText)
			if st := s.lookupStream(sid); st != nil {
				s.terminateStream(st, rejectErr, false)
			}
			s.resolveSynAck(sid, rejectErr)
		case cmdServerSettings:
			if !s.isClient {
				if length > 0 {
					if err := discardBytes(s.br, length); err != nil {
						return err
					}
				}
				return errors.New("anytls: unexpected ServerSettings from client")
			}
			if length > 0 {
				bodyText, err := readText(s.br, length)
				if err != nil {
					return err
				}
				lines := strings.Split(bodyText, "\n")
				for _, line := range lines {
					kv := strings.SplitN(line, "=", 2)
					if len(kv) != 2 {
						continue
					}
					if kv[0] != "v" {
						continue
					}
					if v, err := strconv.Atoi(kv[1]); err == nil {
						s.peerVersion.Store(uint32(byte(v)))
					}
				}
			} else {
				errors.LogWarning(ctx, "anytls: empty ServerSettings from server")
			}
		case cmdUpdatePaddingScheme:
			if !s.isClient {
				if length > 0 {
					if err := discardBytes(s.br, length); err != nil {
						return err
					}
				}
				return errors.New("anytls: unexpected UpdatePaddingScheme from client")
			}
			if length > 0 {
				bodyText, err := readText(s.br, length)
				if err != nil {
					return err
				}
				scheme, perr := parsePaddingScheme(bodyText)
				if perr == nil && scheme != nil {
					s.schemeMu.Lock()
					s.paddingScheme = scheme
					s.schemeMu.Unlock()
				}
			} else {
				errors.LogWarning(ctx, "anytls: empty UpdatePaddingScheme from server")
			}
		case cmdAlert:
			if !s.isClient {
				if length > 0 {
					if err := discardBytes(s.br, length); err != nil {
						return err
					}
				}
				return errors.New("anytls: unexpected Alert from client")
			}
			var bodyText string
			if length > 0 {
				bodyText, err = readText(s.br, length)
				if err != nil {
					return err
				}
			}
			alertText := "anytls: server alert"
			if bodyText != "" {
				alertText += ": " + bodyText
			}
			return errors.New(alertText)
		default:
			if length > 0 {
				if err := discardBytes(s.br, length); err != nil {
					return err
				}
			}
			errors.LogWarning(ctx, "anytls: unknown cmd=", cmd, " streamId=", sid)
			return errors.New("anytls: unknown cmd")
		}
	}
}
