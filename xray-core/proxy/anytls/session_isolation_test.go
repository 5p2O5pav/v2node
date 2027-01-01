package anytls

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	stdnet "net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type fakeTarget struct {
	dest  xnet.Destination
	link  *transport.Link
	read  buf.Reader
	write *pipe.Writer
}

type fakeDispatcher struct {
	targets chan *fakeTarget
}

func (d *fakeDispatcher) Type() interface{} { return routing.DispatcherType() }
func (d *fakeDispatcher) Start() error      { return nil }
func (d *fakeDispatcher) Close() error      { return nil }
func (d *fakeDispatcher) DispatchLink(context.Context, xnet.Destination, *transport.Link) error {
	return nil
}
func (d *fakeDispatcher) Dispatch(_ context.Context, dest xnet.Destination) (*transport.Link, error) {
	uplinkReader, uplinkWriter := pipe.New(pipe.WithSizeLimit(1024))
	downlinkReader, downlinkWriter := pipe.New(pipe.WithSizeLimit(1024))
	link := &transport.Link{Reader: downlinkReader, Writer: uplinkWriter}
	select {
	case d.targets <- &fakeTarget{dest: dest, link: link, read: uplinkReader, write: downlinkWriter}:
	default:
	}
	return link, nil
}

func newTestServerSession(t *testing.T, dispatcher routing.Dispatcher, limits Limits) (*session, stdnet.Conn) {
	t.Helper()
	serverConn, clientConn := stdnet.Pipe()
	sess := &session{
		isClient:      false,
		conn:          serverConn,
		br:            &buf.BufferedReader{Reader: buf.NewReader(serverConn)},
		bw:            buf.NewBufferedWriter(buf.NewWriter(serverConn)),
		dispatcher:    dispatcher,
		handshakeDone: true,
		streams:       make(map[uint32]*stream),
		synAckCh:      make(map[uint32]chan error),
	}
	sess.fw = newFrameWriter(sess.bw)
	sess.peerVersion.Store(2)
	sess.initResources(limits)
	go sess.outboundLoop()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := sess.readLoop(ctx); err != nil && !sess.isClosed() {
			sess.close(err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		sess.close(nil)
		_ = clientConn.Close()
		<-done
	})
	return sess, clientConn
}

func rawFrameBytes(cmd byte, sid uint32, body []byte) []byte {
	b := make([]byte, 7+len(body))
	b[0] = cmd
	binary.BigEndian.PutUint32(b[1:5], sid)
	binary.BigEndian.PutUint16(b[5:7], uint16(len(body)))
	copy(b[7:], body)
	return b
}

func socksAddrBytes(t *testing.T, host string, port uint16) []byte {
	t.Helper()
	b := buf.New()
	defer b.Release()
	if err := M.SocksaddrSerializer.WriteAddrPort(b, M.ParseSocksaddrHostPort(host, port)); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), b.Bytes()...)
}

func writeClientBytes(t *testing.T, conn stdnet.Conn, data []byte) {
	t.Helper()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	defer conn.SetWriteDeadline(time.Time{})
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("write client bytes: %v", err)
	}
}

func openTestStream(t *testing.T, conn stdnet.Conn, sid uint32, host string, port uint16, initial []byte) {
	t.Helper()
	writeClientBytes(t, conn, rawFrameBytes(cmdSYN, sid, nil))
	body := append(socksAddrBytes(t, host, port), initial...)
	writeClientBytes(t, conn, rawFrameBytes(cmdPSH, sid, body))
}

type serverFrame struct {
	cmd  byte
	sid  uint32
	body []byte
}

func readServerFrame(conn stdnet.Conn, timeout time.Duration) (serverFrame, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})
	for {
		var hdr [7]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return serverFrame{}, err
		}
		length := int(binary.BigEndian.Uint16(hdr[5:7]))
		body := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(conn, body); err != nil {
				return serverFrame{}, err
			}
		}
		f := serverFrame{cmd: hdr[0], sid: binary.BigEndian.Uint32(hdr[1:5]), body: body}
		if f.cmd == cmdWaste {
			continue
		}
		return f, nil
	}
}

func waitTarget(t *testing.T, ch <-chan *fakeTarget, port uint16) *fakeTarget {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case target := <-ch:
			if uint16(target.dest.Port) == port {
				return target
			}
		case <-deadline:
			t.Fatalf("target port %d was not dispatched", port)
		}
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition was not met before timeout")
}

func readTargetData(t *testing.T, reader buf.Reader, timeout time.Duration) []byte {
	t.Helper()
	ch := make(chan []byte, 1)
	go func() {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			ch <- nil
			return
		}
		var out []byte
		for _, b := range mb {
			out = append(out, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
		ch <- out
	}()
	select {
	case out := <-ch:
		if out == nil {
			t.Fatal("target link was closed before delivering data")
		}
		return out
	case <-time.After(timeout):
		t.Fatal("timed out reading target")
		return nil
	}
}

func TestAnyTLSSlowStreamIsolationAndBudget(t *testing.T) {
	baseline := sharedBufferBudget.current()
	dispatcher := &fakeDispatcher{targets: make(chan *fakeTarget, 16)}
	limits := Limits{
		MaxStreamsPerSession:    8,
		MaxStreamQueueBytes:     16 * 1024,
		MaxSessionBufferedBytes: 64 * 1024,
		MaxOutboundQueueBytes:   128 * 1024,
		MaxQueueItems:           32,
	}
	sess, clientConn := newTestServerSession(t, dispatcher, limits)

	openTestStream(t, clientConn, 2, "127.0.0.1", 1001, []byte("a"))
	_ = waitTarget(t, dispatcher.targets, 1001)

	payload := bytes.Repeat([]byte("a"), 4000)
	for i := 0; i < 10; i++ {
		writeClientBytes(t, clientConn, rawFrameBytes(cmdPSH, 2, payload))
	}
	waitFor(t, 3*time.Second, func() bool {
		return sess.lookupStream(2) == nil
	})

	// A second stream on the same session must still be accepted, dispatched
	// and delivered while the first target remains completely unread.
	openTestStream(t, clientConn, 3, "127.0.0.1", 1002, []byte("hello B"))
	fastTarget := waitTarget(t, dispatcher.targets, 1002)
	if got := string(readTargetData(t, fastTarget.read, 3*time.Second)); got != "hello B" {
		t.Fatalf("unexpected data for second stream: %q", got)
	}

	// The slow stream must have received FIN, while stream 3 must not. The
	// session itself must stay alive.
	sawFIN2 := false
	sawSYNACK3 := false
	sawFIN3 := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (!sawFIN2 || !sawSYNACK3) {
		f, err := readServerFrame(clientConn, 500*time.Millisecond)
		if err != nil {
			if ne, ok := err.(stdnet.Error); ok && ne.Timeout() {
				continue
			}
			t.Fatalf("read server frame: %v", err)
		}
		if f.cmd == cmdFIN && f.sid == 2 {
			sawFIN2 = true
		}
		if f.cmd == cmdFIN && f.sid == 3 {
			sawFIN3 = true
		}
		if f.cmd == cmdSYNACK && f.sid == 3 {
			sawSYNACK3 = true
		}
	}
	if !sawFIN2 || !sawSYNACK3 || sawFIN3 {
		t.Fatalf("unexpected frames: fin2=%v synack3=%v fin3=%v", sawFIN2, sawSYNACK3, sawFIN3)
	}
	if sess.isClosed() {
		t.Fatal("session was closed by a single slow stream")
	}

	writeClientBytes(t, clientConn, rawFrameBytes(cmdFIN, 3, nil))
	sess.close(nil)
	_ = clientConn.Close()
	waitFor(t, 3*time.Second, func() bool {
		return sess.memoryUsed() == 0 && sharedBufferBudget.current() == baseline
	})
}

func TestAnyTLSUDPQueueOverflowDropsWithoutClosingStream(t *testing.T) {
	baseline := sharedBufferBudget.current()
	dispatcher := &fakeDispatcher{targets: make(chan *fakeTarget, 16)}
	limits := Limits{
		MaxStreamsPerSession:    8,
		MaxStreamQueueBytes:     16 * 1024,
		MaxSessionBufferedBytes: 64 * 1024,
		MaxOutboundQueueBytes:   128 * 1024,
		MaxQueueItems:           32,
	}
	sess, clientConn := newTestServerSession(t, dispatcher, limits)

	var request bytes.Buffer
	if err := uot.WriteRequest(&request, uot.Request{
		IsConnect:   true,
		Destination: M.ParseSocksaddrHostPort("127.0.0.1", 1003),
	}); err != nil {
		t.Fatal(err)
	}
	writeClientBytes(t, clientConn, rawFrameBytes(cmdSYN, 4, nil))
	addr := socksAddrBytes(t, "sp.v2.udp-over-tcp.arpa", 0)
	initial := append(addr, request.Bytes()...)
	writeClientBytes(t, clientConn, rawFrameBytes(cmdPSH, 4, initial))
	udpTarget := waitTarget(t, dispatcher.targets, 1003)

	payload := bytes.Repeat([]byte("u"), 4000)
	packet := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(packet[:2], uint16(len(payload)))
	copy(packet[2:], payload)
	for i := 0; i < 10; i++ {
		writeClientBytes(t, clientConn, rawFrameBytes(cmdPSH, 4, packet))
	}
	time.Sleep(100 * time.Millisecond)
	if sess.lookupStream(4) == nil {
		t.Fatal("UDP stream was closed by queue overflow")
	}
	if sess.isClosed() {
		t.Fatal("session was closed by UDP queue overflow")
	}
	// At least the first datagram must still be readable from the target; the
	// rest may be dropped, but the link must not have been torn down.
	if got := readTargetData(t, udpTarget.read, 2*time.Second); len(got) == 0 {
		t.Fatal("UDP target link was torn down or empty")
	}

	// Make sure no FIN was generated for the UDP stream.
	if f, err := readServerFrame(clientConn, 200*time.Millisecond); err == nil {
		if f.cmd == cmdFIN && f.sid == 4 {
			t.Fatal("UDP queue overflow generated FIN")
		}
	} else if ne, ok := err.(stdnet.Error); !ok || !ne.Timeout() {
		t.Fatalf("read server frame: %v", err)
	}

	sess.close(nil)
	_ = clientConn.Close()
	waitFor(t, 3*time.Second, func() bool {
		return sess.memoryUsed() == 0 && sharedBufferBudget.current() == baseline
	})
}

func TestAnyTLSOutboundQueueBackpressure(t *testing.T) {
	baseline := sharedBufferBudget.current()
	serverConn, clientConn := stdnet.Pipe()
	sess := &session{
		isClient: true,
		conn:     serverConn,
		br:       &buf.BufferedReader{Reader: buf.NewReader(serverConn)},
		bw:       buf.NewBufferedWriter(buf.NewWriter(serverConn)),
		streams:  make(map[uint32]*stream),
		synAckCh: make(map[uint32]chan error),
	}
	sess.fw = newFrameWriter(sess.bw)
	sess.initResources(Limits{
		MaxStreamsPerSession:    8,
		MaxStreamQueueBytes:     16 * 1024,
		MaxSessionBufferedBytes: 64 * 1024,
		MaxOutboundQueueBytes:   16 * 1024,
		MaxQueueItems:           32,
	})
	defer func() {
		sess.close(nil)
		_ = clientConn.Close()
	}()

	done := make(chan error, 1)
	go func() {
		for i := 0; i < 64; i++ {
			b := buf.NewWithSize(4096)
			b.Extend(2)
			if err := sess.enqueueStreamData(1, buf.MultiBuffer{b}, false); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	select {
	case err := <-done:
		t.Fatalf("data producer did not apply backpressure: err=%v closed=%v", err, sess.isClosed())
	case <-time.After(100 * time.Millisecond):
	}
	if sess.isClosed() {
		t.Fatal("outbound queue pressure closed the session")
	}
	if sess.memoryUsed() > 64*1024 {
		t.Fatalf("session memory exceeded limit: %d", sess.memoryUsed())
	}

	sess.close(nil)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blocked producer returned nil after session close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked producer was not released by session close")
	}
	waitFor(t, 3*time.Second, func() bool {
		return sess.memoryUsed() == 0 && sharedBufferBudget.current() == baseline
	})
}

func TestAnyTLSSynAckTimeoutOnlyClosesThatStream(t *testing.T) {
	oldTimeout := synAckTimeout
	synAckTimeout = 100 * time.Millisecond
	defer func() { synAckTimeout = oldTimeout }()

	baseline := sharedBufferBudget.current()
	serverConn, clientConn := stdnet.Pipe()
	sess := &session{
		isClient: true,
		conn:     serverConn,
		br:       &buf.BufferedReader{Reader: buf.NewReader(serverConn)},
		bw:       buf.NewBufferedWriter(buf.NewWriter(serverConn)),
		streams:  make(map[uint32]*stream),
		synAckCh: make(map[uint32]chan error),
	}
	sess.fw = newFrameWriter(sess.bw)
	sess.peekPaddingNil()
	sess.nextSID.Store(2)
	sess.peerVersion.Store(2)
	sess.pktCounter.Store(1)
	sess.initResources(Limits{MaxStreamsPerSession: 8, MaxStreamQueueBytes: 16 * 1024, MaxSessionBufferedBytes: 64 * 1024, MaxOutboundQueueBytes: 128 * 1024, MaxQueueItems: 32})
	go sess.outboundLoop()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := sess.readLoop(ctx); err != nil && !sess.isClosed() {
			sess.close(err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		sess.close(nil)
		_ = clientConn.Close()
		<-done
	})

	r, w := pipe.New(pipe.WithSizeLimit(1024))
	link := &transport.Link{Reader: r, Writer: w}
	_, err := sess.openStream(ctx, xnet.TCPDestination(xnet.LocalHostIP, 1004), link)
	if err == nil {
		t.Fatal("expected SYNACK timeout")
	}
	if sess.isClosed() {
		t.Fatal("SYNACK timeout closed the whole session")
	}
	if sess.lookupStream(2) != nil || sess.activeStreams.Load() != 0 {
		t.Fatalf("timed out stream was not cleaned up: stream=%v active=%d", sess.lookupStream(2), sess.activeStreams.Load())
	}
	sess.close(nil)
	_ = clientConn.Close()
	waitFor(t, 3*time.Second, func() bool {
		return sharedBufferBudget.current() == baseline
	})
}

// peekPaddingNil keeps the test session's padding scheme nil so raw open
// frames are written without allocating padding buffers.
func (s *session) peekPaddingNil() {
	s.schemeMu.Lock()
	s.paddingScheme = nil
	s.schemeMu.Unlock()
}

// Keep imported net used on all build tags.
var _ = xnet.Network_TCP

func writePipeString(t *testing.T, w *pipe.Writer, payload string) {
	t.Helper()
	b := buf.New()
	copy(b.Extend(int32(len(payload))), payload)
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
}

func TestAnyTLSClientServerHandshakeAndData(t *testing.T) {
	baseline := sharedBufferBudget.current()
	dispatcher := &fakeDispatcher{targets: make(chan *fakeTarget, 16)}
	limits := Limits{
		MaxStreamsPerSession:    16,
		MaxStreamQueueBytes:     128 * 1024,
		MaxSessionBufferedBytes: 512 * 1024,
		MaxOutboundQueueBytes:   128 * 1024,
		MaxQueueItems:           64,
	}

	serverConn, clientConn := stdnet.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	serverSess := &session{
		isClient:   false,
		conn:       serverConn,
		br:         &buf.BufferedReader{Reader: buf.NewReader(serverConn)},
		bw:         buf.NewBufferedWriter(buf.NewWriter(serverConn)),
		dispatcher: dispatcher,
		streams:    make(map[uint32]*stream),
		synAckCh:   make(map[uint32]chan error),
	}
	serverSess.fw = newFrameWriter(serverSess.bw)
	serverSess.peerVersion.Store(1)
	serverSess.initResources(limits)

	clientSess := &session{
		isClient:      true,
		conn:          clientConn,
		br:            &buf.BufferedReader{Reader: buf.NewReader(clientConn)},
		bw:            buf.NewBufferedWriter(buf.NewWriter(clientConn)),
		paddingScheme: getDefaultPaddingScheme(),
		streams:       make(map[uint32]*stream),
		synAckCh:      make(map[uint32]chan error),
	}
	clientSess.fw = newFrameWriter(clientSess.bw)
	clientSess.initResources(limits)
	clientSess.nextSID.Store(1)
	clientSess.pktCounter.Store(1)
	clientSess.peerVersion.Store(1)

	serverDone := make(chan struct{})
	clientDone := make(chan struct{})
	go serverSess.outboundLoop()
	go clientSess.outboundLoop()
	go func() {
		defer close(serverDone)
		if err := serverSess.readLoop(ctx); err != nil && !serverSess.isClosed() {
			serverSess.close(err)
		}
	}()
	go func() {
		defer close(clientDone)
		if err := clientSess.readLoop(ctx); err != nil && !clientSess.isClosed() {
			clientSess.close(err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		clientSess.close(nil)
		serverSess.close(nil)
		<-clientDone
		<-serverDone
	})

	openStream := func(port uint16) (*stream, *transport.Link, buf.Reader, *pipe.Writer) {
		inR, inW := pipe.New(pipe.WithSizeLimit(64 * 1024))
		outR, outW := pipe.New(pipe.WithSizeLimit(64 * 1024))
		link := &transport.Link{Reader: inR, Writer: outW}
		st, err := clientSess.openStream(ctx, xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(port)), link)
		if err != nil {
			t.Fatalf("openStream: %v", err)
		}
		return st, link, outR, inW
	}

	st, link, localOutReader, localInWriter := openStream(2001)
	target := waitTarget(t, dispatcher.targets, 2001)
	go clientSess.pumpRawToSession(st, link)

	writePipeString(t, localInWriter, "ping")
	if got := string(readTargetData(t, target.read, 3*time.Second)); got != "ping" {
		t.Fatalf("target got %q", got)
	}
	writePipeString(t, target.write, "pong")
	if got := string(readTargetData(t, localOutReader, 3*time.Second)); got != "pong" {
		t.Fatalf("client local got %q", got)
	}

	// Wait until the client learned the server speaks version 2, then open two
	// more streams. The second one (sid >= 2) must complete the SYNACK wait.
	waitFor(t, 3*time.Second, func() bool { return clientSess.peerVersion.Load() >= 2 })
	for i := 0; i < 2; i++ {
		port := uint16(2002 + i)
		st2, link2, localOut2, localIn2 := openStream(port)
		target2 := waitTarget(t, dispatcher.targets, port)
		go clientSess.pumpRawToSession(st2, link2)
		_ = localOut2
		writePipeString(t, localIn2, "hello")
		if got := string(readTargetData(t, target2.read, 3*time.Second)); got != "hello" {
			t.Fatalf("stream %d target got %q", st2.sid, got)
		}
	}

	clientSess.close(nil)
	serverSess.close(nil)
	waitFor(t, 3*time.Second, func() bool {
		return clientSess.memoryUsed() == 0 && serverSess.memoryUsed() == 0 && sharedBufferBudget.current() == baseline
	})
}
