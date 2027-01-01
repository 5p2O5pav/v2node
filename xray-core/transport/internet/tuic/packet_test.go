package tuic

import (
	"testing"
	"time"
)

func TestUDPDefraggerExpiresIncompletePackets(t *testing.T) {
	d := newUDPDefragger()
	first := &udpMessage{packetID: 1, fragmentTotal: 2, fragmentID: 0, data: make([]byte, 100)}
	if got := d.feed(first); got != nil {
		t.Fatal("incomplete packet completed unexpectedly")
	}
	if len(d.packetMap) != 1 || d.bytes != 100 {
		t.Fatalf("unexpected defrag state: packets=%d bytes=%d", len(d.packetMap), d.bytes)
	}
	d.packetMap[1].created = time.Now().Add(-udpDefragTimeout - time.Second)

	second := &udpMessage{packetID: 2, fragmentTotal: 2, fragmentID: 0, data: make([]byte, 20)}
	if got := d.feed(second); got != nil {
		t.Fatal("second incomplete packet completed unexpectedly")
	}
	if _, ok := d.packetMap[1]; ok {
		t.Fatal("expired incomplete packet was retained")
	}
	if d.bytes != 20 {
		t.Fatalf("expired bytes were not released: %d", d.bytes)
	}
	d.clear()
	if d.bytes != 0 || len(d.packetMap) != 0 {
		t.Fatal("clear did not release defrag state")
	}
}

func TestUDPDefraggerBoundsEntriesAndBytes(t *testing.T) {
	d := newUDPDefragger()
	for i := 0; i < maxDefragPackets+10; i++ {
		msg := &udpMessage{
			packetID:      uint16(i),
			fragmentTotal: 2,
			fragmentID:    0,
			data:          make([]byte, 100),
		}
		d.feed(msg)
		if len(d.packetMap) > maxDefragPackets {
			t.Fatalf("packet map exceeded limit: %d", len(d.packetMap))
		}
		if d.bytes > maxDefragBufferedBytes {
			t.Fatalf("defrag bytes exceeded limit: %d", d.bytes)
		}
	}
	// Completing a retained packet must release its accounted bytes.
	if got := d.feed(&udpMessage{
		packetID:      999,
		fragmentTotal: 2,
		fragmentID:    0,
		data:          make([]byte, 100),
	}); got != nil {
		t.Fatal("unexpected completion for new packet")
	}
	before := d.bytes
	done := d.feed(&udpMessage{
		packetID:      999,
		fragmentTotal: 2,
		fragmentID:    1,
		data:          make([]byte, 50),
	})
	if done == nil || len(done.data) != 150 {
		t.Fatalf("packet was not reassembled: %#v", done)
	}
	if d.bytes != before-100 {
		t.Fatalf("completed packet bytes not released: before=%d after=%d", before, d.bytes)
	}
}
