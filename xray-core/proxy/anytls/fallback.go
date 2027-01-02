package anytls

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed fallback_index.html
var defaultFallbackHTML []byte

const (
	fallbackModeStatic = "static"
	fallbackModeProxy  = "proxy"

	maxPlainSniff        = 8 * 1024
	maxHTTPRequestLine   = 8 * 1024
	maxHTTPHeaders       = 32 * 1024
	fallbackReadTimeout  = 5 * time.Second
	fallbackWriteTimeout = 10 * time.Second
	proxyDialTimeout     = 5 * time.Second
	proxyIdleTimeout     = 60 * time.Second
	httpTimeFormat       = "Mon, 02 Jan 2006 15:04:05 GMT"
)

const (
	httpStartNeedMore = iota
	httpStartHTTP
	httpStartNotHTTP
)

var knownHTTPMethods = map[string]struct{}{
	"GET":     {},
	"HEAD":    {},
	"POST":    {},
	"PUT":     {},
	"DELETE":  {},
	"OPTIONS": {},
	"PATCH":   {},
	"CONNECT": {},
	"TRACE":   {},
	"PRI":     {},
}

type fallbackHandler struct {
	mode           string
	staticDir      string
	index          string
	localAddr      string
	proxyTransport *http.Transport
}

func newFallbackHandler(cfg *FallbackConfig) (*fallbackHandler, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, nil
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = fallbackModeStatic
	}
	if mode != fallbackModeStatic && mode != fallbackModeProxy {
		return nil, fmt.Errorf("anytls fallback: unsupported mode %q", cfg.Mode)
	}
	index := cfg.Index
	if index == "" {
		index = "index.html"
	}
	if strings.ContainsAny(index, "/\\") || index == "." || index == ".." || strings.ContainsRune(index, '\x00') {
		return nil, fmt.Errorf("anytls fallback: invalid index %q", cfg.Index)
	}

	h := &fallbackHandler{mode: mode}
	switch mode {
	case fallbackModeStatic:
		if cfg.LocalAddr != "" {
			return nil, errors.New("anytls fallback: LocalAddr is only valid in proxy mode")
		}
		h.staticDir = cfg.StaticDir
		h.index = index
	case fallbackModeProxy:
		if cfg.StaticDir != "" || cfg.Index != "" {
			return nil, errors.New("anytls fallback: StaticDir/Index are only valid in static mode")
		}
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(cfg.LocalAddr))
		if err != nil || host == "" {
			return nil, fmt.Errorf("anytls fallback: invalid LocalAddr %q", cfg.LocalAddr)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("anytls fallback: invalid LocalAddr port %q", cfg.LocalAddr)
		}
		h.localAddr = cfg.LocalAddr
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		h.proxyTransport = &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: proxyDialTimeout, KeepAlive: 30 * time.Second}).DialContext,
			Protocols:             protocols,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		}
	}
	return h, nil
}

type prefixedConn struct {
	net.Conn
	prefix []byte
	pos    int
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if c.pos < len(c.prefix) {
		n := copy(p, c.prefix[c.pos:])
		c.pos += n
		return n, nil
	}
	return c.Conn.Read(p)
}

type prefixStream struct {
	conn   net.Conn
	prefix []byte
	pos    int
}

func (s *prefixStream) Read(p []byte) (int, error) {
	if s.pos < len(s.prefix) {
		n := copy(p, s.prefix[s.pos:])
		s.pos += n
		return n, nil
	}
	return s.conn.Read(p)
}

func (s *prefixStream) remainingPrefix() []byte {
	if s.pos >= len(s.prefix) {
		return nil
	}
	return s.prefix[s.pos:]
}

func isTLSClientHelloPrefix(b []byte) bool {
	return len(b) >= 3 && b[0] == 0x16 && b[1] == 0x03 && b[2] >= 0x01 && b[2] <= 0x04
}

func httpRequestStart(b []byte) int {
	if len(b) == 0 {
		return httpStartNeedMore
	}
	for i := 0; i < len(b) && i < 8; i++ {
		c := b[i]
		if c == ' ' {
			if _, ok := knownHTTPMethods[string(b[:i])]; ok {
				return httpStartHTTP
			}
			return httpStartNotHTTP
		}
		if c < 'A' || c > 'Z' {
			return httpStartNotHTTP
		}
	}
	if len(b) >= 8 {
		return httpStartNotHTTP
	}
	s := string(b)
	for method := range knownHTTPMethods {
		if strings.HasPrefix(method, s) {
			return httpStartNeedMore
		}
	}
	return httpStartNotHTTP
}

// preTLSSniff classifies a raw TCP connection before the TLS wrapper runs. For
// TLS connections it returns a conn replaying the sniffed prefix. For handled
// plaintext/unknown connections it returns ok=false after responding/closing.
func preTLSSniff(conn net.Conn) (net.Conn, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(fallbackReadTimeout))
	defer conn.SetReadDeadline(time.Time{})

	prefix := make([]byte, 0, 64)
	tmp := make([]byte, 64)
	for len(prefix) < maxPlainSniff {
		if isTLSClientHelloPrefix(prefix) {
			return &prefixedConn{Conn: conn, prefix: prefix}, true
		}
		if len(prefix) > 0 && prefix[0] != 0x16 {
			switch httpRequestStart(prefix) {
			case httpStartHTTP:
				_ = writeNginxError(conn, pagePlainHTTP, false)
				_ = conn.Close()
				return nil, false
			case httpStartNotHTTP:
				_ = conn.Close()
				return nil, false
			}
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			prefix = append(prefix, tmp[:n]...)
			continue
		}
		if err != nil {
			_ = conn.Close()
			return nil, false
		}
	}
	_ = conn.Close()
	return nil, false
}

// readInitialPrefix reads the first application bytes after TLS handshake.
// It stops as soon as the bytes match a configured AnyTLS auth hash or look
// like an HTTP request line; all bytes are returned so callers can replay them.
func readInitialPrefix(conn net.Conn, matchesAuth func([]byte) bool) ([]byte, error) {
	buf := make([]byte, 0, 8192)
	tmp := make([]byte, 4096)
	for len(buf) < maxPlainSniff {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) >= 34 && matchesAuth(buf[:34]) {
				return buf, nil
			}
			start := httpRequestStart(buf)
			if start == httpStartHTTP || (len(buf) >= 34 && start == httpStartNotHTTP) {
				return buf, nil
			}
			if start == httpStartNotHTTP {
				// A valid AnyTLS auth header is written as at least one full
				// TLS record (>=34 bytes). A short non-HTTP prefix is unknown
				// traffic, not a partial AnyTLS auth header.
				return buf, nil
			}
		}
		if err != nil {
			if len(buf) > 0 {
				return buf, nil
			}
			return nil, err
		}
	}
	return buf, nil
}

type nginxPageSpec struct {
	status  int
	reason  string
	title   string
	heading string
}

var (
	pageBadRequest      = nginxPageSpec{400, "Bad Request", "Bad Request", "Bad Request"}
	pagePlainHTTP       = nginxPageSpec{400, "Bad Request", "The plain HTTP request was sent to HTTPS port", "The plain HTTP request was sent to HTTPS port"}
	pageForbidden       = nginxPageSpec{403, "Forbidden", "Forbidden", "Forbidden"}
	pageNotFound        = nginxPageSpec{404, "Not Found", "Not Found", "Not Found"}
	pageNotAllowed      = nginxPageSpec{405, "Not Allowed", "Not Allowed", "Not Allowed"}
	pageURITooLong      = nginxPageSpec{414, "Request-URI Too Large", "Request-URI Too Large", "Request-URI Too Large"}
	pageHeadersTooLarge = nginxPageSpec{431, "Request Header Fields Too Large", "Request Header Fields Too Large", "Request Header Fields Too Large"}
	pageInternalError   = nginxPageSpec{500, "Internal Server Error", "Internal Server Error", "Internal Server Error"}
	pageBadGateway      = nginxPageSpec{502, "Bad Gateway", "Bad Gateway", "Bad Gateway"}
	pageGatewayTimeout  = nginxPageSpec{504, "Gateway Time-out", "Gateway Time-out", "Gateway Time-out"}
)

func nginxPageBody(spec nginxPageSpec) []byte {
	return []byte(fmt.Sprintf("<html>\r\n<head><title>%d %s</title></head>\r\n<body>\r\n<center><h1>%d %s</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n",
		spec.status, spec.title, spec.status, spec.heading))
}

func writeResponse(conn net.Conn, status int, reason, contentType string, contentLength int64, body []byte, headOnly bool) error {
	_ = conn.SetWriteDeadline(time.Now().Add(fallbackWriteTimeout))
	defer conn.SetWriteDeadline(time.Time{})
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, reason)
	b.WriteString("Server: nginx\r\n")
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(httpTimeFormat))
	fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	fmt.Fprintf(&b, "Content-Length: %d\r\n", contentLength)
	b.WriteString("Connection: close\r\n\r\n")
	_, err := io.WriteString(conn, b.String())
	if err != nil || headOnly || len(body) == 0 {
		return err
	}
	_, err = conn.Write(body)
	return err
}

func writeNginxError(conn net.Conn, spec nginxPageSpec, headOnly bool) error {
	body := nginxPageBody(spec)
	return writeResponse(conn, spec.status, spec.reason, "text/html", int64(len(body)), body, headOnly)
}

func (h *fallbackHandler) Handle(conn net.Conn, prefix []byte) error {
	if looksLikeHTTP2(prefix) {
		_ = conn.SetReadDeadline(time.Time{})
		return h.handleHTTP2(conn, prefix)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	stream := &prefixStream{conn: conn, prefix: prefix}

	if httpRequestStart(prefix) != httpStartHTTP {
		_ = writeNginxError(conn, pageBadRequest, false)
		return nil
	}
	head, method, target, _, perr := readHTTPHead(stream)
	switch {
	case errors.Is(perr, errURITooLong):
		_ = writeNginxError(conn, pageURITooLong, false)
		return nil
	case errors.Is(perr, errHeadersTooLarge):
		_ = writeNginxError(conn, pageHeadersTooLarge, false)
		return nil
	case perr != nil:
		_ = writeNginxError(conn, pageBadRequest, false)
		return nil
	}

	if h.mode == fallbackModeProxy {
		_ = conn.SetReadDeadline(time.Time{})
		return h.proxy(conn, head, stream)
	}
	headOnly := method == "HEAD"
	if method != "GET" && method != "HEAD" {
		_ = writeNginxError(conn, pageNotAllowed, headOnly)
		return nil
	}
	return h.serveStatic(conn, target, headOnly)
}

var (
	errURITooLong      = errors.New("request URI too long")
	errHeadersTooLarge = errors.New("request headers too large")
	errBadHTTPRequest  = errors.New("bad HTTP request")
	errForbiddenPath   = errors.New("forbidden path")
)

func readByte(r io.Reader) (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(r, b[:])
	return b[0], err
}

func validHTTPMethod(method string) bool {
	if method == "" {
		return false
	}
	for i := 0; i < len(method); i++ {
		c := method[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))) {
			return false
		}
	}
	return true
}

func readHTTPHead(r io.Reader) (head []byte, method, target, proto string, err error) {
	line := make([]byte, 0, 256)
	first := true
	total := 0
	for {
		b, rerr := readByte(r)
		if rerr != nil {
			return head, "", "", "", errBadHTTPRequest
		}
		head = append(head, b)
		total++
		if total > maxHTTPHeaders {
			return head, "", "", "", errHeadersTooLarge
		}
		if b == '\n' {
			text := strings.TrimSuffix(string(line), "\r")
			if first {
				if len(text) > maxHTTPRequestLine {
					return head, "", "", "", errURITooLong
				}
				parts := strings.Split(text, " ")
				if len(parts) != 3 || !validHTTPMethod(parts[0]) || parts[1] == "" {
					return head, "", "", "", errBadHTTPRequest
				}
				if parts[2] != "HTTP/1.0" && parts[2] != "HTTP/1.1" {
					return head, "", "", "", errBadHTTPRequest
				}
				method, target, proto = parts[0], parts[1], parts[2]
				first = false
			} else if text == "" {
				return head, method, target, proto, nil
			} else if !strings.Contains(text, ":") {
				return head, "", "", "", errBadHTTPRequest
			}
			line = line[:0]
			continue
		}
		line = append(line, b)
		if first && len(line) > maxHTTPRequestLine {
			return head, "", "", "", errURITooLong
		}
	}
}

func decodeStaticPath(target string) (string, error) {
	rawPath := target
	if i := strings.IndexAny(rawPath, "?#"); i >= 0 {
		rawPath = rawPath[:i]
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", errBadHTTPRequest
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil || !strings.HasPrefix(decoded, "/") {
		return "", errBadHTTPRequest
	}
	if strings.ContainsRune(decoded, '\x00') {
		return "", errForbiddenPath
	}
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." {
			return "", errForbiddenPath
		}
	}
	return decoded, nil
}

type staticResolution struct {
	file        *os.File
	info        os.FileInfo
	contentType string
	useDefault  bool
	errPage     *nginxPageSpec
}

func (h *fallbackHandler) resolveStatic(target string) staticResolution {
	decoded, derr := decodeStaticPath(target)
	if derr != nil {
		if errors.Is(derr, errForbiddenPath) {
			return staticResolution{errPage: &pageForbidden}
		}
		return staticResolution{errPage: &pageBadRequest}
	}
	clean := path.Clean(decoded)
	if !strings.HasPrefix(clean, "/") {
		return staticResolution{errPage: &pageForbidden}
	}
	if decoded == "/" || strings.HasSuffix(decoded, "/") || clean == "/" {
		clean = path.Join(clean, h.index)
	}

	if h.staticDir == "" {
		if clean == "/"+h.index || clean == "/index.html" {
			return staticResolution{contentType: "text/html", useDefault: true}
		}
		return staticResolution{errPage: &pageNotFound}
	}

	root, err := filepath.Abs(h.staticDir)
	if err != nil {
		return staticResolution{errPage: &pageInternalError}
	}
	filePath := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
	if !pathWithinRoot(root, filePath) {
		return staticResolution{errPage: &pageForbidden}
	}
	f, err := os.Open(filePath)
	if err != nil {
		isRootIndex := clean == "/"+h.index || clean == "/index.html"
		if isRootIndex && os.IsNotExist(err) {
			return staticResolution{contentType: "text/html", useDefault: true}
		}
		switch {
		case os.IsPermission(err):
			return staticResolution{errPage: &pageForbidden}
		case os.IsNotExist(err):
			return staticResolution{errPage: &pageNotFound}
		default:
			return staticResolution{errPage: &pageInternalError}
		}
	}
	info, err := f.Stat()
	if err == nil && info.IsDir() {
		_ = f.Close()
		filePath = filepath.Join(filePath, h.index)
		if !pathWithinRoot(root, filePath) {
			return staticResolution{errPage: &pageForbidden}
		}
		f, err = os.Open(filePath)
		if err != nil {
			switch {
			case os.IsPermission(err):
				return staticResolution{errPage: &pageForbidden}
			case os.IsNotExist(err):
				return staticResolution{errPage: &pageNotFound}
			default:
				return staticResolution{errPage: &pageInternalError}
			}
		}
		if info, err = f.Stat(); err != nil || info.IsDir() {
			_ = f.Close()
			return staticResolution{errPage: &pageNotFound}
		}
	}
	if err != nil {
		_ = f.Close()
		return staticResolution{errPage: &pageInternalError}
	}
	if !pathWithinRootResolved(root, filePath) {
		_ = f.Close()
		return staticResolution{errPage: &pageForbidden}
	}
	contentType := mime.TypeByExtension(strings.ToLower(filepath.Ext(filePath)))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	return staticResolution{file: f, info: info, contentType: contentType}
}

func (h *fallbackHandler) serveStatic(conn net.Conn, target string, headOnly bool) error {
	res := h.resolveStatic(target)
	if res.errPage != nil {
		_ = writeNginxError(conn, *res.errPage, headOnly)
		return nil
	}
	if res.useDefault {
		return writeResponse(conn, 200, "OK", "text/html", int64(len(defaultFallbackHTML)), defaultFallbackHTML, headOnly)
	}
	if res.file == nil {
		_ = writeNginxError(conn, pageInternalError, headOnly)
		return nil
	}
	defer res.file.Close()
	if err := writeResponse(conn, 200, "OK", res.contentType, res.info.Size(), nil, headOnly); err != nil {
		return nil
	}
	if headOnly {
		return nil
	}
	_ = conn.SetWriteDeadline(time.Now().Add(proxyIdleTimeout))
	_, _ = io.Copy(conn, res.file)
	return nil
}

func looksLikeHTTP2(prefix []byte) bool {
	return len(prefix) >= 4 && string(prefix[:4]) == "PRI "
}

type closeNotifyConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *closeNotifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.onClose)
	return err
}

type singleConnListener struct {
	conn      net.Conn
	addr      net.Addr
	done      chan struct{}
	closeOnce sync.Once
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{
		conn: conn,
		addr: conn.LocalAddr(),
		done: make(chan struct{}),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.conn != nil {
		conn := l.conn
		l.conn = nil
		return &closeNotifyConn{Conn: conn, onClose: l.finish}, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.finish()
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.addr
}

func (l *singleConnListener) finish() {
	l.closeOnce.Do(func() { close(l.done) })
}

func (h *fallbackHandler) handleHTTP2(conn net.Conn, prefix []byte) error {
	wrapped := &prefixedConn{Conn: conn, prefix: prefix}
	listener := newSingleConnListener(wrapped)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{
		Handler:           http.HandlerFunc(h.serveHTTP2),
		Protocols:         protocols,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHTTPHeaders,
	}
	_ = server.Serve(listener)
	return nil
}

func (h *fallbackHandler) writeH2Body(w http.ResponseWriter, method string, status int, contentType string, body []byte) {
	hdr := w.Header()
	hdr.Set("Server", "nginx")
	hdr.Set("Content-Type", contentType)
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if method != "HEAD" {
		_, _ = w.Write(body)
	}
}

func (h *fallbackHandler) writeH2Error(w http.ResponseWriter, method string, spec nginxPageSpec) {
	h.writeH2Body(w, method, spec.status, "text/html", nginxPageBody(spec))
}

func (h *fallbackHandler) serveHTTP2(w http.ResponseWriter, r *http.Request) {
	if h.mode == fallbackModeProxy {
		h.h2Proxy(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		h.writeH2Error(w, r.Method, pageNotAllowed)
		return
	}
	res := h.resolveStatic(r.RequestURI)
	if res.errPage != nil {
		h.writeH2Error(w, r.Method, *res.errPage)
		return
	}
	if res.useDefault {
		h.writeH2Body(w, r.Method, 200, "text/html", defaultFallbackHTML)
		return
	}
	if res.file == nil {
		h.writeH2Error(w, r.Method, pageInternalError)
		return
	}
	defer res.file.Close()
	w.Header().Set("Server", "nginx")
	w.Header().Set("Content-Type", res.contentType)
	w.Header().Set("Content-Length", strconv.FormatInt(res.info.Size(), 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != "HEAD" {
		_, _ = io.Copy(w, res.file)
	}
}

func isHopByHopHeader(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func removeHopByHopHeaders(h http.Header) {
	for k := range h {
		if isHopByHopHeader(k) {
			h.Del(k)
		}
	}
}

func (h *fallbackHandler) h2Proxy(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = "http"
	outReq.URL.Host = h.localAddr
	outReq.Host = r.Host
	outReq.Close = false
	removeHopByHopHeaders(outReq.Header)
	resp, err := h.proxyTransport.RoundTrip(outReq)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			h.writeH2Error(w, r.Method, pageGatewayTimeout)
		} else {
			h.writeH2Error(w, r.Method, pageBadGateway)
		}
		return
	}
	defer resp.Body.Close()
	for k, values := range resp.Header {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	if w.Header().Get("Server") == "" {
		w.Header().Set("Server", "nginx")
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != "HEAD" {
		_, _ = io.Copy(w, resp.Body)
	}
}

func pathWithinRoot(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

func pathWithinRootResolved(root, candidate string) bool {
	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	candidateResolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return false
	}
	return pathWithinRoot(rootResolved, candidateResolved)
}

func (h *fallbackHandler) proxy(conn net.Conn, head []byte, stream *prefixStream) error {
	localConn, err := net.DialTimeout("tcp", h.localAddr, proxyDialTimeout)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			_ = writeNginxError(conn, pageGatewayTimeout, false)
		} else {
			_ = writeNginxError(conn, pageBadGateway, false)
		}
		return nil
	}
	defer localConn.Close()
	_ = conn.SetDeadline(time.Now().Add(proxyIdleTimeout))
	_ = localConn.SetDeadline(time.Now().Add(proxyIdleTimeout))

	if len(head) > 0 {
		if _, err := localConn.Write(head); err != nil {
			return nil
		}
	}
	if rem := stream.remainingPrefix(); len(rem) > 0 {
		if _, err := localConn.Write(rem); err != nil {
			return nil
		}
	}

	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(localConn, conn)
		if cw, ok := localConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- err
	}()
	go func() {
		_, err := io.Copy(conn, localConn)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- err
	}()
	<-done
	<-done
	return nil
}
