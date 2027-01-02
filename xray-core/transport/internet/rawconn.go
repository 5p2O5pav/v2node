package internet

import (
	"context"
	"net"
)

// RawConnFilter inspects a raw accepted TCP connection before TLS wrapping.
// It returns (conn, true) to continue processing with conn (which may wrap the
// original to replay sniffed bytes), or (nil, false) if the connection was
// already handled and consumed.
type RawConnFilter func(net.Conn) (net.Conn, bool)

type rawConnFilterKey struct{}

func ContextWithRawConnFilter(ctx context.Context, filter RawConnFilter) context.Context {
	if filter == nil {
		return ctx
	}
	return context.WithValue(ctx, rawConnFilterKey{}, filter)
}

func RawConnFilterFromContext(ctx context.Context) RawConnFilter {
	if ctx == nil {
		return nil
	}
	filter, _ := ctx.Value(rawConnFilterKey{}).(RawConnFilter)
	return filter
}
