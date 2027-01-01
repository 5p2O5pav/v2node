package anytls

import (
	"context"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/anytls/singbridge"
	"github.com/xtls/xray-core/transport"
)

var synAckTimeout = 3 * time.Second

// writePacketWithPadding consumes frames and guarantees all owned buffers are
// released on every return path.
func (s *session) writePacketWithPadding(packetIndex uint32, frames buf.MultiBuffer) error {
	scheme := s.currentPaddingScheme()
	var pktSizes []int
	if scheme != nil && packetIndex < scheme.stop {
		pktSizes = scheme.GenerateRecordPayloadSizes(packetIndex)
	}
	return s.writePacketWithSizes(frames, pktSizes)
}

// writePacketWithSizes consumes frames and guarantees all owned buffers are
// released on every return path.
func (s *session) writePacketWithSizes(frames buf.MultiBuffer, pktSizes []int) error {
	if frames.IsEmpty() {
		return nil
	}
	b := frames
	defer func() {
		if b != nil && !b.IsEmpty() {
			buf.ReleaseMulti(b)
		}
	}()

	if len(pktSizes) == 0 {
		owned := b
		b = nil
		if err := s.bw.WriteMultiBuffer(owned); err != nil {
			return err
		}
		return s.fw.flush()
	}

	for _, targetSize := range pktSizes {
		size := int32(targetSize)
		remain := b.Len()
		if size == CheckMark {
			if b.IsEmpty() {
				break
			}
			continue
		}
		if size <= 7 || size >= 8192 {
			return errors.New("anytls: invalid padding scheme")
		}
		switch {
		case remain > size:
			var data buf.MultiBuffer
			b, data = buf.SplitSize(b, size)
			if err := s.bw.WriteMultiBuffer(data); err != nil {
				return err
			}
			if err := s.fw.flush(); err != nil {
				return err
			}
		case remain > 0:
			if pad := int(size - remain - 7); pad > 0 {
				wb := buf.New()
				wb.Extend(int32(pad))
				pf := (&frame{cmd: cmdWaste, sid: 0}).toMultiBufferWithBody(wb)
				final, _ := buf.MergeMulti(b, pf)
				b = nil
				if err := s.bw.WriteMultiBuffer(final); err != nil {
					return err
				}
				if err := s.fw.flush(); err != nil {
					return err
				}
			} else {
				owned := b
				b = nil
				if err := s.bw.WriteMultiBuffer(owned); err != nil {
					return err
				}
				if err := s.fw.flush(); err != nil {
					return err
				}
			}
		default:
			wb := buf.New()
			wb.Extend(size)
			pf := (&frame{cmd: cmdWaste, sid: 0}).toMultiBufferWithBody(wb)
			if err := s.bw.WriteMultiBuffer(pf); err != nil {
				return err
			}
			if err := s.fw.flush(); err != nil {
				return err
			}
		}
	}
	if b != nil && !b.IsEmpty() {
		owned := b
		b = nil
		if err := s.bw.WriteMultiBuffer(owned); err != nil {
			return err
		}
		if err := s.fw.flush(); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) openStream(ctx context.Context, target net.Destination, link *transport.Link) (*stream, error) {
	if s.isClosed() {
		return nil, errors.New("anytls: session closed")
	}

	actualDest := target
	if target.Network == net.Network_UDP {
		actualDest = net.Destination{
			Network: net.Network_TCP,
			Address: net.ParseAddress(uot.MagicAddress),
			Port:    0,
		}
	}

	sid := s.nextSID.Add(1) - 1
	st := newStream(sid, link, s)
	st.initialized = true
	st.isUDP = target.Network == net.Network_UDP
	if st.isUDP {
		st.uotRequest = &uot.Request{IsConnect: true, Destination: singbridge.ToSocksaddr(target)}
	}
	if s.client != nil {
		st.dieHook = func() {
			if s.isClosed() || s.activeStreams.Load() != 0 {
				return
			}
			s.client.markSessionIdle(s)
		}
	}
	if !s.registerClientStream(st) {
		st.close(nil)
		return nil, errors.New("anytls: session closed or too many streams")
	}
	fail := func(err error, sendFIN bool) (*stream, error) {
		s.terminateStream(st, err, sendFIN)
		return nil, err
	}

	waitForSynAck := sid >= 2 && s.peerVersion.Load() >= 2
	var ch chan error
	if waitForSynAck {
		ch = make(chan error, 1)
		s.synAckMu.Lock()
		s.synAckCh[sid] = ch
		s.synAckMu.Unlock()
		defer func() {
			s.synAckMu.Lock()
			if s.synAckCh[sid] == ch {
				delete(s.synAckCh, sid)
			}
			s.synAckMu.Unlock()
		}()
	}

	addrBuf := buf.New()
	if err := M.SocksaddrSerializer.WriteAddrPort(addrBuf, singbridge.ToSocksaddr(actualDest)); err != nil {
		addrBuf.Release()
		return fail(errors.New("anytls: write socks addr failed").Base(err), false)
	}

	s.openMu.Lock()
	var frames buf.MultiBuffer
	if !s.settingsSent {
		scheme := s.currentPaddingScheme()
		md5Value := ""
		if scheme != nil {
			md5Value = scheme.md5
		}
		frames = append(frames, (&frame{cmd: cmdSettings, sid: 0, data: []byte("v=2\nclient=xray\npadding-md5=" + md5Value)}).toMultiBuffer()...)
		s.settingsSent = true
	}
	frames = append(frames, newFrame(cmdSYN, sid).toMultiBuffer()...)
	frames = append(frames, (&frame{cmd: cmdPSH, sid: sid}).toMultiBufferWithBody(addrBuf)...)
	err := s.enqueueRawPacket(frames, true)
	s.openMu.Unlock()
	if err != nil {
		return nil, err
	}

	if waitForSynAck {
		timer := time.NewTimer(synAckTimeout)
		defer timer.Stop()
		select {
		case serr := <-ch:
			if serr != nil {
				s.terminateStream(st, serr, false)
				return nil, serr
			}
		case <-st.done:
			err := st.result()
			if err == nil {
				err = errors.New("anytls: stream closed before SYNACK")
			}
			return nil, err
		case <-s.closeDone:
			err := s.closeError()
			if err == nil {
				err = errors.New("anytls: session closed")
			}
			return nil, err
		case <-timer.C:
			timeoutErr := errors.New("anytls: SYNACK timeout")
			s.terminateStream(st, timeoutErr, true)
			return nil, timeoutErr
		case <-ctx.Done():
			s.terminateStream(st, ctx.Err(), true)
			return nil, ctx.Err()
		}
	}
	if st.isClosed() {
		err := st.result()
		if err == nil {
			err = errors.New("anytls: stream closed")
		}
		return nil, err
	}

	if st.isUDP {
		reqBuf := buf.New()
		if err := uot.WriteRequest(reqBuf, *st.uotRequest); err != nil {
			reqBuf.Release()
			return fail(errors.New("anytls: write UoT request failed").Base(err), true)
		}
		if err := s.enqueueStreamData(sid, buf.MultiBuffer{reqBuf}, true); err != nil {
			return nil, err
		}
	}

	if st.isUDP {
		st.startUDPIdleWatch()
		go s.runClientUDPStream(ctx, st, link)
	} else {
		go s.writeStreamQueueToLink(st, link)
	}
	return st, nil
}
