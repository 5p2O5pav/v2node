package anytls

import (
	"bytes"
	"context"
	"encoding/binary"
	stderrors "errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	sessionctx "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/anytls/singbridge"
	"github.com/xtls/xray-core/transport"
)

const maxUoTPendingBytes = 128 * 1024

type streamItem struct {
	mb buf.MultiBuffer
	n  int64
}

func newStreamItem(mb buf.MultiBuffer) *streamItem {
	return &streamItem{mb: mb, n: bufferCapacity(mb)}
}

func (i *streamItem) queueSize() int64 { return i.n }

func (i *streamItem) drop() {
	if i.mb != nil {
		i.mb = buf.ReleaseMulti(i.mb)
	}
}

type stream struct {
	sid  uint32
	sess *session

	mu     sync.Mutex
	link   *transport.Link
	closed bool

	done     chan struct{}
	doneOnce sync.Once
	errMu    sync.Mutex
	err      error
	dieHook  func()

	queue *memoryQueue

	isUDP      bool
	uotRequest *uot.Request

	// udpIdleTimer is guarded by mu; udpLastActive is updated atomically by
	// both uplink and downlink UDP traffic.
	udpIdleTimer  *time.Timer
	udpLastActive atomic.Int64

	// initialized is owned by the session read loop.
	initialized bool

	// serverPaddingRemaining limits trigger padding for server responses to
	// this stream. It is owned by the stream's pumpRawToSession goroutine.
	serverPaddingRemaining int
}

func newStream(sid uint32, link *transport.Link, s *session) *stream {
	st := &stream{
		sid:                    sid,
		sess:                   s,
		link:                   link,
		done:                   make(chan struct{}),
		serverPaddingRemaining: 2,
	}
	st.queue = newMemoryQueue(
		s.limits.MaxStreamQueueBytes,
		s.limits.MaxQueueItems,
		s.reserveMemory,
		s.releaseMemory,
	)
	return st
}

func (st *stream) isClosed() bool {
	st.mu.Lock()
	closed := st.closed
	st.mu.Unlock()
	return closed
}

// setLink installs the upstream link produced by the dispatcher. If the stream
// was already closed while dispatching, the new link is released immediately.
func (st *stream) setLink(link *transport.Link) bool {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		if link != nil {
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
		}
		return false
	}
	st.link = link
	st.mu.Unlock()
	return true
}

func (st *stream) close(err error) {
	st.doneOnce.Do(func() {
		st.errMu.Lock()
		st.err = err
		st.errMu.Unlock()

		st.mu.Lock()
		st.closed = true
		link := st.link
		st.link = nil
		timer := st.udpIdleTimer
		st.udpIdleTimer = nil
		st.mu.Unlock()
		if timer != nil {
			timer.Stop()
		}

		if st.queue != nil {
			st.queue.close()
		}
		if link != nil {
			common.Interrupt(link.Reader)
			common.Close(link.Writer)
		}
		close(st.done)
		if st.dieHook != nil {
			st.dieHook()
		}
	})
}

func (st *stream) touchUDPActive() {
	st.udpLastActive.Store(time.Now().UnixNano())
}

func (st *stream) startUDPIdleWatch() {
	if st == nil || st.sess == nil {
		return
	}
	timeout := st.sess.limits.UDPIdleTimeout
	if timeout <= 0 {
		return
	}
	st.mu.Lock()
	if st.closed || st.udpIdleTimer != nil {
		st.mu.Unlock()
		return
	}
	st.udpLastActive.Store(time.Now().UnixNano())
	st.udpIdleTimer = time.AfterFunc(timeout, st.checkUDPIdle)
	st.mu.Unlock()
}

func (st *stream) checkUDPIdle() {
	if st == nil || st.sess == nil {
		return
	}
	timeout := st.sess.limits.UDPIdleTimeout
	if timeout <= 0 {
		return
	}
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	idle := time.Since(time.Unix(0, st.udpLastActive.Load()))
	if idle < timeout {
		if st.udpIdleTimer != nil {
			st.udpIdleTimer.Reset(timeout - idle)
		}
		st.mu.Unlock()
		return
	}
	st.udpIdleTimer = nil
	st.mu.Unlock()
	st.sess.terminateStream(st, nil, true)
}

func (st *stream) result() error {
	st.errMu.Lock()
	defer st.errMu.Unlock()
	return st.err
}

func (s *session) newDispatchContext(ctx context.Context) context.Context {
	dispatchCtx := sessionctx.SubContextFromMuxInbound(ctx)
	if s.noTLS {
		if content := sessionctx.ContentFromContext(dispatchCtx); content != nil {
			content.SetAttribute("anytls", "notls")
		}
	}
	return dispatchCtx
}

func (s *session) withAccessMessage(ctx, dispatchCtx context.Context, dest net.Destination) context.Context {
	accessMessage := &log.AccessMessage{
		From:   s.conn.RemoteAddr(),
		To:     dest,
		Status: log.AccessAccepted,
	}
	if inbound := sessionctx.InboundFromContext(ctx); inbound != nil && inbound.User != nil {
		accessMessage.Email = inbound.User.Email
	}
	return log.ContextWithAccessMessage(dispatchCtx, accessMessage)
}

func (s *session) runServerTCPStream(ctx context.Context, st *stream, dest net.Destination) {
	dispatchCtx := s.withAccessMessage(ctx, s.newDispatchContext(ctx), dest)
	link, err := s.dispatcher.Dispatch(dispatchCtx, dest)
	if err != nil {
		errors.LogWarning(ctx, "anytls: new stream dispatcher error, streamId=", st.sid, " err=", err)
		s.rejectNewStream(st, "anytls: dispatcher error: "+err.Error())
		return
	}
	if !st.setLink(link) {
		return
	}
	if err := s.sendFrame(newFrame(cmdSYNACK, st.sid)); err != nil {
		return
	}
	if st.isClosed() {
		return
	}
	go s.pumpRawToSession(st, link)
	s.writeStreamQueueToLink(st, link)
}

func (s *session) rejectNewStream(st *stream, reason string) {
	data := []byte(reason)
	if len(data) > maxFramePayload {
		data = data[:maxFramePayload]
	}
	if err := s.sendFrame(&frame{cmd: cmdSYNACK, sid: st.sid, data: data}); err != nil {
		// sendFrame already closes the session on queue failure.
	}
	s.terminateStream(st, errors.New(reason), false)
}

// writeStreamQueueToLink is the only goroutine that writes incoming AnyTLS
// stream data to the local/target transport link. A slow link blocks only this
// stream, never the shared session read loop.
func (s *session) writeStreamQueueToLink(st *stream, link *transport.Link) {
	for {
		qi, ok := st.queue.pop()
		if !ok {
			return
		}
		item := qi.(*streamItem)
		mb := item.mb
		item.mb = nil
		err := link.Writer.WriteMultiBuffer(mb)
		st.queue.complete(item)
		if err != nil {
			s.terminateStream(st, err, true)
			return
		}
	}
}

func (s *session) pumpRawToSession(st *stream, link *transport.Link) {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			s.terminateStream(st, nil, true)
			return
		}
		if mb.IsEmpty() {
			continue
		}
		pad := s.isClient
		if !s.isClient && s.clientServerPadding && st.serverPaddingRemaining > 0 {
			pad = true
			st.serverPaddingRemaining--
		}
		if err := s.enqueueStreamData(st.sid, mb, pad); err != nil {
			return
		}
	}
}

func (s *session) pumpUoTToSession(st *stream, link *transport.Link, isConnect bool, dest M.Socksaddr) {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			s.terminateStream(st, nil, true)
			return
		}
		if !mb.IsEmpty() {
			st.touchUDPActive()
		}
		for {
			var b *buf.Buffer
			mb, b = buf.SplitFirst(mb)
			if b == nil {
				break
			}
			length := b.Len()
			if length > maxFramePayload {
				b.Release()
				continue
			}
			packetDest := dest
			if !isConnect && b.UDP != nil {
				packetDest = singbridge.ToSocksaddr(*b.UDP)
			}
			header := buf.New()
			if !isConnect {
				if err := uot.AddrParser.WriteAddrPort(header, packetDest); err != nil {
					header.Release()
					b.Release()
					buf.ReleaseMulti(mb)
					s.terminateStream(st, err, true)
					return
				}
			}
			p := header.Extend(2)
			binary.BigEndian.PutUint16(p, uint16(length))
			if err := s.enqueueStreamData(st.sid, buf.MultiBuffer{header, b}, s.isClient); err != nil {
				buf.ReleaseMulti(mb)
				return
			}
		}
	}
}

type uotInput struct {
	sess *session
	data []byte
}

func (p *uotInput) appendMultiBuffer(mb buf.MultiBuffer) bool {
	total := int(mb.Len())
	if total == 0 {
		buf.ReleaseMulti(mb)
		return true
	}
	if len(p.data)+total > maxUoTPendingBytes {
		buf.ReleaseMulti(mb)
		return false
	}
	if !p.sess.reserveMemory(int64(total)) {
		buf.ReleaseMulti(mb)
		return false
	}
	for _, b := range mb {
		if b != nil {
			p.data = append(p.data, b.Bytes()...)
		}
	}
	buf.ReleaseMulti(mb)
	return true
}

func (p *uotInput) consume(n int) {
	if n <= 0 {
		return
	}
	if n > len(p.data) {
		n = len(p.data)
	}
	if n == len(p.data) {
		p.data = p.data[:0]
	} else {
		copy(p.data, p.data[n:])
		p.data = p.data[:len(p.data)-n]
	}
	p.sess.releaseMemory(int64(n))
}

func (p *uotInput) close() {
	if len(p.data) > 0 {
		p.sess.releaseMemory(int64(len(p.data)))
	}
	p.data = nil
}

func isIncompleteUoTError(err error) bool {
	return stderrors.Is(err, io.EOF) || stderrors.Is(err, io.ErrUnexpectedEOF)
}

func (s *session) runServerUDPStream(ctx context.Context, st *stream) {
	if err := s.sendFrame(newFrame(cmdSYNACK, st.sid)); err != nil {
		return
	}
	s.runUDPStream(ctx, st, nil, true)
}

func (s *session) runClientUDPStream(ctx context.Context, st *stream, link *transport.Link) {
	s.runUDPStream(ctx, st, link, false)
}

func (s *session) runUDPStream(ctx context.Context, st *stream, link *transport.Link, isServer bool) {
	input := &uotInput{sess: s}
	defer input.close()

	var (
		request   *uot.Request
		isConnect bool
		dest      M.Socksaddr
	)
	if !isServer {
		request = st.uotRequest
		isConnect = true
		dest = request.Destination
	}

	for {
		qi, ok := st.queue.pop()
		if !ok {
			return
		}
		item := qi.(*streamItem)
		mb := item.mb
		item.mb = nil
		ok = input.appendMultiBuffer(mb)
		st.queue.complete(item)
		if !ok {
			s.terminateStream(st, errors.New("anytls: UDP input buffer exceeded"), true)
			return
		}

		if request == nil {
			reader := bytes.NewReader(input.data)
			req, err := uot.ReadRequest(reader)
			if err != nil {
				if isIncompleteUoTError(err) {
					continue
				}
				s.terminateStream(st, errors.New("anytls: UDP failed to parse request").Base(err), true)
				return
			}
			consumed := len(input.data) - reader.Len()
			input.consume(consumed)
			request = req
			isConnect = req.IsConnect
			dest = req.Destination

			if isServer {
				requestDest, err := singbridge.ToDestination(req.Destination, net.Network_UDP)
				if err != nil {
					s.terminateStream(st, errors.New("anytls: UDP invalid destination").Base(err), true)
					return
				}
				dispatchCtx := s.withAccessMessage(ctx, s.newDispatchContext(ctx), requestDest)
				link, err = s.dispatcher.Dispatch(dispatchCtx, requestDest)
				if err != nil {
					s.terminateStream(st, errors.New("anytls: UDP dispatcher error").Base(err), true)
					return
				}
				if !st.setLink(link) {
					return
				}
				go s.pumpUoTToSession(st, link, isConnect, dest)
			}
		}

		if link == nil {
			continue
		}
		for {
			if len(input.data) == 0 {
				break
			}
			packetDest := dest
			offset := 0
			if !isConnect {
				reader := bytes.NewReader(input.data)
				d, err := uot.AddrParser.ReadAddrPort(reader)
				if err != nil {
					if isIncompleteUoTError(err) {
						break
					}
					s.terminateStream(st, errors.New("anytls: UDP packet has invalid destination address").Base(err), true)
					return
				}
				packetDest = d
				offset = len(input.data) - reader.Len()
			}
			if len(input.data) < offset+2 {
				break
			}
			length := int(binary.BigEndian.Uint16(input.data[offset : offset+2]))
			if len(input.data) < offset+2+length {
				break
			}
			payload := input.data[offset+2 : offset+2+length]
			b := buf.NewWithSize(int32(length))
			if length > 0 {
				copy(b.Extend(int32(length)), payload)
			}
			packetDestination, err := singbridge.ToDestination(packetDest, net.Network_UDP)
			if err != nil {
				b.Release()
				s.terminateStream(st, err, true)
				return
			}
			b.UDP = &packetDestination
			input.consume(offset + 2 + length)
			if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
				s.terminateStream(st, err, true)
				return
			}
		}
	}
}
