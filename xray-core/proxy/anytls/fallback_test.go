package anytls

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func handleOnce(t *testing.T, h *fallbackHandler, request string) string {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverConn.Close()
		_ = h.Handle(serverConn, []byte(request))
	}()
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	resp, _ := io.ReadAll(clientConn)
	_ = clientConn.Close()
	<-done
	return string(resp)
}

func TestFallbackHandlerConfigValidation(t *testing.T) {
	if h, err := newFallbackHandler(nil); err != nil || h != nil {
		t.Fatalf("nil config: h=%v err=%v", h, err)
	}
	if _, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "bad"}); err == nil {
		t.Fatal("expected invalid mode error")
	}
	if _, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "static", LocalAddr: "127.0.0.1:8080"}); err == nil {
		t.Fatal("expected static+LocalAddr error")
	}
	if _, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "proxy", StaticDir: "/tmp", LocalAddr: "127.0.0.1:8080"}); err == nil {
		t.Fatal("expected proxy+StaticDir error")
	}
	if _, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "proxy", Index: "index.html", LocalAddr: "127.0.0.1:8080"}); err == nil {
		t.Fatal("expected proxy+Index error")
	}
	if _, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "proxy"}); err == nil {
		t.Fatal("expected empty LocalAddr error")
	}
	if h, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "proxy", LocalAddr: "127.0.0.1:8080"}); err != nil || h == nil {
		t.Fatalf("valid proxy config: h=%v err=%v", h, err)
	}
}

func TestFallbackStaticDefaultPageAndErrors(t *testing.T) {
	h, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "static"})
	if err != nil {
		t.Fatal(err)
	}
	resp := handleOnce(t, h, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") || !strings.Contains(resp, "Server: nginx\r\n") || !strings.Contains(resp, "Welcome to nginx!") {
		t.Fatalf("unexpected default page response:\n%s", resp)
	}
	resp = handleOnce(t, h, "GET /missing HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 404 Not Found\r\n") {
		t.Fatalf("unexpected 404 response:\n%s", resp)
	}
	resp = handleOnce(t, h, "POST / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 405 Not Allowed\r\n") {
		t.Fatalf("unexpected 405 response:\n%s", resp)
	}
	resp = handleOnce(t, h, "GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 403 Forbidden\r\n") {
		t.Fatalf("unexpected traversal response:\n%s", resp)
	}
	resp = handleOnce(t, h, "BROKEN\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 400 Bad Request\r\n") {
		t.Fatalf("unexpected bad request response:\n%s", resp)
	}
	resp = handleOnce(t, h, "HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") || strings.Contains(resp, "<h1>Welcome to nginx!</h1>") {
		t.Fatalf("HEAD response should not include body:\n%s", resp)
	}
}

func TestFallbackStaticCustomDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("custom-index"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello-file"), 0o644); err != nil {
		t.Fatal(err)
	}
	h, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "static", StaticDir: dir, Index: "index.html"})
	if err != nil {
		t.Fatal(err)
	}
	resp := handleOnce(t, h, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if !strings.Contains(resp, "custom-index") {
		t.Fatalf("root did not serve index: %s", resp)
	}
	resp = handleOnce(t, h, "GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	if !strings.Contains(resp, "hello-file") || !strings.Contains(resp, "Content-Length: 10\r\n") {
		t.Fatalf("file response invalid:\n%s", resp)
	}
}

func TestFallbackProxyMode(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 && bytes.Contains(buf[:n], []byte("\r\n\r\n")) {
						break
					}
					if err != nil {
						return
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
			}(conn)
		}
	}()
	h, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "proxy", LocalAddr: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer serverConn.Close()
		_ = h.Handle(serverConn, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	}()
	_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	var got []byte
	for {
		n, err := clientConn.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
			if bytes.Contains(got, []byte("\r\n\r\nok")) {
				break
			}
		}
		if err != nil {
			break
		}
	}
	_ = clientConn.Close()
	<-done
	if !bytes.Contains(got, []byte("200 OK")) || !bytes.HasSuffix(got, []byte("\r\n\r\nok")) {
		t.Fatalf("unexpected proxied response: %q", got)
	}

	// A closed local port should produce nginx 502.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	h2, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "proxy", LocalAddr: deadAddr})
	if err != nil {
		t.Fatal(err)
	}
	resp := handleOnce(t, h2, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 502 Bad Gateway\r\n") {
		t.Fatalf("expected 502 for closed local port, got:\n%s", resp)
	}
}

func TestPreTLSSniff(t *testing.T) {
	// Plain HTTP to the TLS port returns nginx plain-HTTP 400.
	serverConn, clientConn := net.Pipe()
	result := make(chan bool, 1)
	go func() {
		_, ok := preTLSSniff(serverConn)
		result <- ok
	}()
	_, _ = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, _ := io.ReadAll(clientConn)
	_ = clientConn.Close()
	if <-result {
		t.Fatal("plain HTTP should not continue to TLS")
	}
	if !strings.Contains(string(resp), "400 The plain HTTP request was sent to HTTPS port") || !strings.Contains(string(resp), "Server: nginx") {
		t.Fatalf("unexpected plain HTTP response: %s", resp)
	}

	// Unknown plaintext is closed without response.
	serverConn2, clientConn2 := net.Pipe()
	go func() {
		_, _ = preTLSSniff(serverConn2)
		_ = serverConn2.Close()
	}()
	_, _ = clientConn2.Write([]byte("SSH-2.0-test\r\n"))
	_ = clientConn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, _ := clientConn2.Read(buf)
	_ = clientConn2.Close()
	if n != 0 {
		t.Fatalf("unknown plaintext should produce no response, got %q", buf[:n])
	}

	// TLS ClientHello prefix is replayed to the TLS layer.
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02, 0x03}
	serverConn3, clientConn3 := net.Pipe()
	wrapped := make(chan net.Conn, 1)
	go func() {
		conn, ok := preTLSSniff(serverConn3)
		if !ok {
			wrapped <- nil
			return
		}
		wrapped <- conn
	}()
	go func() { _, _ = clientConn3.Write(hello) }()
	conn := <-wrapped
	if conn == nil {
		t.Fatal("TLS prefix should be passed through")
	}
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, hello) {
		t.Fatalf("TLS prefix replay mismatch: %x err=%v", got, err)
	}
	_ = conn.Close()
	_ = clientConn3.Close()
}

func startH2FallbackServer(t *testing.T, h *fallbackHandler) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = h.handleHTTP2(c, nil)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func h2Client() (*http.Client, *http.Transport) {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: protocols}
	return &http.Client{Transport: tr, Timeout: 3 * time.Second}, tr
}

func TestFallbackHTTP2Static(t *testing.T) {
	if httpRequestStart([]byte("PRI * HTTP/2.0")) != httpStartHTTP || !looksLikeHTTP2([]byte("PRI * HTTP/2.0")) {
		t.Fatal("HTTP/2 preface not recognized as HTTP")
	}
	h, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "static"})
	if err != nil {
		t.Fatal(err)
	}
	addr, closeServer := startH2FallbackServer(t, h)
	defer closeServer()
	client, tr := h2Client()
	defer tr.CloseIdleConnections()

	resp, err := client.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", resp.Proto)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Server") != "nginx" || !bytes.Contains(body, []byte("Welcome to nginx!")) {
		t.Fatalf("unexpected h2 static response: status=%d server=%q body=%q", resp.StatusCode, resp.Header.Get("Server"), body)
	}

	resp, err = client.Get("http://" + addr + "/missing")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != 404 || !bytes.Contains(body, []byte("404 Not Found")) {
		t.Fatalf("unexpected h2 404: status=%d body=%q", resp.StatusCode, body)
	}
}

func TestFallbackHTTP2Proxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "ok")
		_, _ = w.Write([]byte("h2-backend:" + r.URL.Path))
	}))
	defer backend.Close()
	addrBackend := strings.TrimPrefix(backend.URL, "http://")
	h, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "proxy", LocalAddr: addrBackend})
	if err != nil {
		t.Fatal(err)
	}
	addr, closeServer := startH2FallbackServer(t, h)
	defer closeServer()
	client, tr := h2Client()
	defer tr.CloseIdleConnections()

	resp, err := client.Get("http://" + addr + "/hello?x=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != 200 || string(body) != "h2-backend:/hello" || resp.Header.Get("X-Backend") != "ok" {
		t.Fatalf("unexpected h2 proxy response: proto=%s status=%d body=%q headers=%v", resp.Proto, resp.StatusCode, body, resp.Header)
	}

	// Closed local port should return nginx 502 over h2.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	h2, err := newFallbackHandler(&FallbackConfig{Enabled: true, Mode: "proxy", LocalAddr: deadAddr})
	if err != nil {
		t.Fatal(err)
	}
	addr2, closeServer2 := startH2FallbackServer(t, h2)
	defer closeServer2()
	resp, err = client.Get("http://" + addr2 + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != 502 || !bytes.Contains(body, []byte("502 Bad Gateway")) {
		t.Fatalf("unexpected h2 502: status=%d body=%q", resp.StatusCode, body)
	}
}
