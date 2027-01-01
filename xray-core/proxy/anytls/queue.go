package anytls

import (
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

const (
	outboundControlReserveBytes = 64 * 1024
	outboundControlReserveItems = 256

	defaultMaxStreamsPerSession    = 256
	defaultMaxStreamQueueBytes     = 128 * 1024
	defaultMaxSessionBufferedBytes = 4 * 1024 * 1024
	defaultMaxOutboundQueueBytes   = 2 * 1024 * 1024
	defaultMaxQueueItems           = 256
	defaultGlobalBufferBudgetBytes = 128 * 1024 * 1024
	defaultUDPIdleTimeout          = 120 * time.Second
)

// Limits bounds buffering and concurrency for AnyTLS sessions. The JSON
// configuration can override the per-session values; zero means default.
type Limits struct {
	MaxStreamsPerSession    int
	MaxStreamQueueBytes     int64
	MaxSessionBufferedBytes int64
	MaxOutboundQueueBytes   int64
	MaxQueueItems           int
	UDPIdleTimeout          time.Duration
}

func defaultLimits() Limits {
	return Limits{
		MaxStreamsPerSession:    defaultMaxStreamsPerSession,
		MaxStreamQueueBytes:     defaultMaxStreamQueueBytes,
		MaxSessionBufferedBytes: defaultMaxSessionBufferedBytes,
		MaxOutboundQueueBytes:   defaultMaxOutboundQueueBytes,
		MaxQueueItems:           defaultMaxQueueItems,
		UDPIdleTimeout:          defaultUDPIdleTimeout,
	}
}

func (l Limits) withDefaults() Limits {
	d := defaultLimits()
	if l.MaxStreamsPerSession <= 0 {
		l.MaxStreamsPerSession = d.MaxStreamsPerSession
	}
	if l.MaxStreamQueueBytes <= 0 {
		l.MaxStreamQueueBytes = d.MaxStreamQueueBytes
	}
	if l.MaxSessionBufferedBytes <= 0 {
		l.MaxSessionBufferedBytes = d.MaxSessionBufferedBytes
	}
	if l.MaxOutboundQueueBytes <= 0 {
		l.MaxOutboundQueueBytes = d.MaxOutboundQueueBytes
	}
	if l.MaxQueueItems <= 0 {
		l.MaxQueueItems = d.MaxQueueItems
	}
	if l.UDPIdleTimeout <= 0 {
		l.UDPIdleTimeout = d.UDPIdleTimeout
	}
	return l
}

type memoryBudget struct {
	mu    sync.Mutex
	limit int64
	used  int64
}

func newMemoryBudget(limit int64) *memoryBudget {
	return &memoryBudget{limit: limit}
}

func (b *memoryBudget) tryReserve(n int64) bool {
	if b == nil || n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit > 0 && b.used+n > b.limit {
		return false
	}
	b.used += n
	return true
}

func (b *memoryBudget) release(n int64) {
	if b == nil || n <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	if b.used < 0 {
		b.used = 0
	}
	b.mu.Unlock()
}

func (b *memoryBudget) current() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

var sharedBufferBudget = newMemoryBudget(defaultGlobalBufferBudgetBytes)

func newGlobalBudget(configured uint64) *memoryBudget {
	if configured == 0 {
		configured = defaultGlobalBufferBudgetBytes
	}
	return newMemoryBudget(int64(configured))
}

type queueItem interface {
	queueSize() int64
	drop()
}

// memoryQueue is a bounded queue. Inbound stream queues use non-blocking
// tryPush; outbound data producers use pushData which applies backpressure
// instead of tearing down healthy TCP streams when the socket is slower than
// the data source. Control frames may use a small reserve above the data limit
// so heartbeats/FIN/SYNACK are not blocked by full data queues.
// Byte accounting remains charged while an item is being processed and is only
// released by complete. close drops all queued (not in-flight) items.
type memoryQueue struct {
	mu      sync.Mutex
	items   []queueItem
	head    int
	bytes   int64
	count   int
	limit   int64
	maxItem int
	closed  bool
	wake    chan struct{}
	space   chan struct{}
	reserve func(int64) bool
	release func(int64)
}

func newMemoryQueue(limit int64, maxItems int, reserve func(int64) bool, release func(int64)) *memoryQueue {
	return &memoryQueue{
		limit:   limit,
		maxItem: maxItems,
		wake:    make(chan struct{}, 1),
		space:   make(chan struct{}),
		reserve: reserve,
		release: release,
	}
}

func (q *memoryQueue) tryPush(item queueItem) bool {
	return q.push(item, false, false)
}

// pushData blocks until capacity and memory budget are available, or the queue
// is closed. It is used by outbound data producers for TCP backpressure.
func (q *memoryQueue) pushData(item queueItem) bool {
	return q.push(item, true, false)
}

// tryPushControl admits small control frames even when the data portion of the
// queue is full, using a bounded reserve above the normal limits.
func (q *memoryQueue) tryPushControl(item queueItem) bool {
	return q.push(item, false, true)
}

func (q *memoryQueue) push(item queueItem, wait, control bool) bool {
	if item == nil {
		return true
	}
	n := item.queueSize()
	for {
		q.mu.Lock()
		if q.closed || n > q.limit {
			q.mu.Unlock()
			return false
		}
		maxBytes := q.limit
		maxCount := q.maxItem
		if control {
			maxBytes += outboundControlReserveBytes
			if maxCount > 0 {
				maxCount += outboundControlReserveItems
			}
		}
		hasRoom := q.bytes+n <= maxBytes && (maxCount <= 0 || q.count < maxCount)
		if hasRoom {
			if q.reserve == nil || q.reserve(n) {
				q.items = append(q.items, item)
				q.bytes += n
				q.count++
				select {
				case q.wake <- struct{}{}:
				default:
				}
				q.mu.Unlock()
				return true
			}
			if !wait {
				q.mu.Unlock()
				return false
			}
		} else if !wait {
			q.mu.Unlock()
			return false
		}
		space := q.space
		q.mu.Unlock()
		if space == nil {
			return false
		}
		if wait {
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-space:
			case <-timer.C:
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		} else {
			<-space
		}
	}
}

func (q *memoryQueue) wakeSpaceLocked() {
	if q.space != nil {
		close(q.space)
		q.space = make(chan struct{})
	}
}

func (q *memoryQueue) wakeSpace() {
	q.mu.Lock()
	q.wakeSpaceLocked()
	q.mu.Unlock()
}

func (q *memoryQueue) pop() (queueItem, bool) {
	for {
		q.mu.Lock()
		if q.head < len(q.items) {
			item := q.items[q.head]
			q.items[q.head] = nil
			q.head++
			if q.head == len(q.items) {
				q.items = q.items[:0]
				q.head = 0
			} else if q.head > 64 && q.head*2 > len(q.items) {
				copy(q.items, q.items[q.head:])
				for i := len(q.items) - q.head; i < len(q.items); i++ {
					q.items[i] = nil
				}
				q.items = q.items[:len(q.items)-q.head]
				q.head = 0
			}
			q.mu.Unlock()
			return item, true
		}
		if q.closed {
			q.mu.Unlock()
			return nil, false
		}
		q.mu.Unlock()
		<-q.wake
	}
}

func (q *memoryQueue) complete(item queueItem) {
	if item == nil {
		return
	}
	n := item.queueSize()
	q.mu.Lock()
	q.bytes -= n
	q.count--
	if q.bytes < 0 {
		q.bytes = 0
	}
	if q.count < 0 {
		q.count = 0
	}
	q.wakeSpaceLocked()
	q.mu.Unlock()
	if q.release != nil {
		q.release(n)
	}
}

func (q *memoryQueue) close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	queued := q.items[q.head:]
	q.items = nil
	q.head = 0
	var queuedBytes int64
	for _, item := range queued {
		queuedBytes += item.queueSize()
	}
	q.bytes -= queuedBytes
	q.count -= len(queued)
	if q.bytes < 0 {
		q.bytes = 0
	}
	if q.count < 0 {
		q.count = 0
	}
	close(q.wake)
	if q.space != nil {
		close(q.space)
		q.space = nil
	}
	q.mu.Unlock()

	if q.release != nil {
		q.release(queuedBytes)
	}
	for _, item := range queued {
		item.drop()
	}
}

func bufferCapacity(mb buf.MultiBuffer) int64 {
	var n int64
	for _, b := range mb {
		if b != nil {
			n += int64(b.Cap())
		}
	}
	return n
}
