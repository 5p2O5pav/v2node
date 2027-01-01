package anytls

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/routing"
)

func newHandshakeTestServerSession(t *testing.T, dispatcher routing.Dispatcher, limits Limits) (*session, stdnet.Conn) {
	t.Helper()
	serverConn, clientConn := stdnet.Pipe()
	sess := &session{
		isClient:      false,
		conn:          serverConn,
		br:            &buf.BufferedReader{Reader: buf.NewReader(serverConn)},
		bw:            buf.NewBufferedWriter(buf.NewWriter(serverConn)),
		dispatcher:    dispatcher,
		handshakeDone: false,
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

func sendTestSettings(t *testing.T, conn stdnet.Conn, body string) {
	t.Helper()
	writeClientBytes(t, conn, rawFrameBytes(cmdSettings, 0, []byte(body)))
	if f, err := readServerFrame(conn, 3*time.Second); err != nil || f.cmd != cmdServerSettings {
		t.Fatalf("read server settings: frame=%+v err=%v", f, err)
	}
}

func readFramesUntilTimeout(conn stdnet.Conn, timeout time.Duration) []serverFrame {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})
	var frames []serverFrame
	for {
		var hdr [7]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return frames
		}
		length := int(binary.BigEndian.Uint16(hdr[5:7]))
		body := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(conn, body); err != nil {
				return frames
			}
		}
		frames = append(frames, serverFrame{cmd: hdr[0], sid: binary.BigEndian.Uint32(hdr[1:5]), body: body})
	}
}

func countWaste(frames []serverFrame) int {
	n := 0
	for _, f := range frames {
		if f.cmd == cmdWaste {
			n++
		}
	}
	return n
}

func TestServerResponsePaddingRequiresCapability(t *testing.T) {
	dispatcher := &fakeDispatcher{targets: make(chan *fakeTarget, 4)}
	limits := Limits{
		MaxStreamsPerSession:    8,
		MaxStreamQueueBytes:     64 * 1024,
		MaxSessionBufferedBytes: 256 * 1024,
		MaxOutboundQueueBytes:   128 * 1024,
		MaxQueueItems:           64,
	}

	// Without the capability line, response frames must remain unpadded.
	sess, clientConn := newHandshakeTestServerSession(t, dispatcher, limits)
	sendTestSettings(t, clientConn, "v=2\npadding-md5=does-not-match\n")
	openTestStream(t, clientConn, 2, "127.0.0.1", 1001, []byte("hello"))
	target := waitTarget(t, dispatcher.targets, 1001)
	writePipeString(t, target.write, "pong")
	frames := readFramesUntilTimeout(clientConn, 300*time.Millisecond)
	if countWaste(frames) != 0 {
		t.Fatalf("unexpected server padding without capability: %d waste frames", countWaste(frames))
	}
	if !framesContainPSH(frames, 2, []byte("pong")) {
		t.Fatalf("response PSH missing: %+v", frames)
	}
	sess.close(nil)

	// With the capability line, the first response PSH should add cmdWaste.
	sess2, clientConn2 := newHandshakeTestServerSession(t, dispatcher, limits)
	sendTestSettings(t, clientConn2, "v=2\npadding-md5=does-not-match\nserver-padding=1\n")
	openTestStream(t, clientConn2, 2, "127.0.0.1", 1002, []byte("hello"))
	target2 := waitTarget(t, dispatcher.targets, 1002)
	writePipeString(t, target2.write, "pong")
	frames2 := readFramesUntilTimeout(clientConn2, 300*time.Millisecond)
	if countWaste(frames2) == 0 {
		t.Fatal("expected server response padding for capable client")
	}
	if !framesContainPSH(frames2, 2, []byte("pong")) {
		t.Fatalf("response PSH missing with padding: %+v", frames2)
	}
	sess2.close(nil)
}

func framesContainPSH(frames []serverFrame, sid uint32, want []byte) bool {
	for _, f := range frames {
		if f.cmd == cmdPSH && f.sid == sid && bytes.Equal(f.body, want) {
			return true
		}
	}
	return false
}

func TestServerResponsePaddingBudget(t *testing.T) {
	dispatcher := &fakeDispatcher{targets: make(chan *fakeTarget, 4)}
	limits := Limits{
		MaxStreamsPerSession:    8,
		MaxStreamQueueBytes:     64 * 1024,
		MaxSessionBufferedBytes: 256 * 1024,
		MaxOutboundQueueBytes:   128 * 1024,
		MaxQueueItems:           64,
	}
	sess, clientConn := newHandshakeTestServerSession(t, dispatcher, limits)
	sess.serverPaddingBudget = 0
	sendTestSettings(t, clientConn, "v=2\npadding-md5=does-not-match\nserver-padding=1\n")
	openTestStream(t, clientConn, 2, "127.0.0.1", 1003, []byte("hello"))
	target := waitTarget(t, dispatcher.targets, 1003)
	writePipeString(t, target.write, "pong")
	frames := readFramesUntilTimeout(clientConn, 300*time.Millisecond)
	if countWaste(frames) != 0 {
		t.Fatalf("budget-zero session sent padding: %d waste frames", countWaste(frames))
	}
	if !framesContainPSH(frames, 2, []byte("pong")) {
		t.Fatalf("response PSH missing with zero budget: %+v", frames)
	}
	sess.close(nil)
}
