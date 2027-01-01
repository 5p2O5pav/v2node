package dispatcher

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

type recordingTimeoutReader struct {
	got         time.Duration
	interrupted atomic.Bool
}

func (r *recordingTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return nil, buf.ErrReadTimeout
}

func (r *recordingTimeoutReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	r.got = d
	return nil, buf.ErrReadTimeout
}

func (r *recordingTimeoutReader) Interrupt() {
	r.interrupted.Store(true)
}

func TestCounterReaderHonorsTimeoutAndInterrupt(t *testing.T) {
	reader := &recordingTimeoutReader{}
	counter := &atomic.Int64{}
	cr := &CounterReader{Reader: reader, Counter: counter}
	want := 123 * time.Millisecond
	if _, err := cr.ReadMultiBufferTimeout(want); err != buf.ErrReadTimeout {
		t.Fatalf("unexpected error: %v", err)
	}
	if reader.got != want {
		t.Fatalf("timeout was %v, want %v", reader.got, want)
	}
	cr.Interrupt()
	if !reader.interrupted.Load() {
		t.Fatal("interrupt was not forwarded to the wrapped reader")
	}
}
