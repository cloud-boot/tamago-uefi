package ministack

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Tests that pin the refusals of stack.go that mutsweep found unpinned.

// countingLink records the highest number of goroutines that were inside
// RecvFrame at once.
type countingLink struct {
	*stubLink
	cur, max atomic.Int32
	calls    atomic.Int32
}

func (l *countingLink) RecvFrame() ([]byte, error) {
	l.calls.Add(1)
	n := l.cur.Add(1)
	for {
		m := l.max.Load()
		if n <= m || l.max.CompareAndSwap(m, n) {
			break
		}
	}
	defer l.cur.Add(-1)
	return l.stubLink.RecvFrame()
}

func TestStackStartRunsOneReceiver(t *testing.T) {
	link := &countingLink{stubLink: newStubLink(net.HardwareAddr{0x52, 0x54, 0, 1, 2, 3})}
	s := New(link)
	s.Start()
	s.Start()
	time.Sleep(100 * time.Millisecond)
	if m := link.max.Load(); m != 1 {
		// Do not Close: a second receiver would close doneCh twice and
		// abort the whole test binary instead of failing this test.
		t.Fatalf("%d receivers ran at once after a double Start, want 1", m)
	}
	s.Close()
}

func TestStackStartAfterCloseDoesNothing(t *testing.T) {
	link := &countingLink{stubLink: newStubLink(net.HardwareAddr{0x52, 0x54, 0, 1, 2, 3})}
	s := New(link)
	s.Close()
	s.Start()
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if started || link.calls.Load() != 0 {
		t.Errorf("Start after Close ran (started=%v, RecvFrame calls=%d)", started, link.calls.Load())
	}
}

func TestDispatchDropsUnboundUDPPort(t *testing.T) {
	e := newDNSMutantEnv(t)
	noPanic(t, "dispatch to an unbound port", func() {
		if err := e.s.dispatch(e.replyFrame(t, 5000, []byte("x"))); err != nil {
			t.Errorf("got %v, want nil", err)
		}
	})
}

func TestIsLimitedBroadcastRefusesOddLengths(t *testing.T) {
	noPanic(t, "isLimitedBroadcast", func() {
		if !isLimitedBroadcast(net.IP{255, 255, 255, 255}) {
			t.Error("255.255.255.255 refused")
		}
		for i := 0; i < 4; i++ {
			ip := net.IP{255, 255, 255, 255}
			ip[i] = 254
			if isLimitedBroadcast(ip) {
				t.Errorf("%v accepted", ip)
			}
		}
		for _, ip := range []net.IP{nil, exact([]byte{255, 255, 255}), exact([]byte{255, 255, 255, 255, 0})} {
			if isLimitedBroadcast(ip) {
				t.Errorf("%d-byte address accepted", len(ip))
			}
		}
	})
}

func TestSendUDP4ChecksDestinationFirst(t *testing.T) {
	e := newDNSMutantEnv(t)
	e.s.Close()
	if err := e.s.sendUDP4(1, 2, net.IP{1, 2, 3}, []byte("x")); err != ErrIPv4InvalidIP {
		t.Errorf("got %v, want ErrIPv4InvalidIP", err)
	}
	if err := e.s.sendUDP4(1, 2, e.dnsIP, []byte("x")); err != ErrStackClosed {
		t.Errorf("got %v, want ErrStackClosed", err)
	}
}

func TestSendUDP4BadMAC(t *testing.T) {
	link := newStubLink(net.HardwareAddr{1, 2, 3, 4, 5}) // 5 bytes: not a MAC
	s := New(link)
	err := s.sendUDP4(68, 67, net.IP{255, 255, 255, 255}, []byte("x"))
	if err != ErrInvalidMAC {
		t.Errorf("broadcast: got %v, want ErrInvalidMAC", err)
	}
	if n := len(link.snapshotSent()); n != 0 {
		t.Errorf("%d frame(s) sent despite the refusal", n)
	}
}

func TestSendIPv4FrameRefusals(t *testing.T) {
	t.Run("bad source MAC", func(t *testing.T) {
		link := newStubLink(net.HardwareAddr{1, 2, 3, 4, 5})
		s := New(link)
		dst := net.IP{10, 0, 2, 3}
		if err := s.SetIPv4Address(net.IP{10, 0, 2, 15}, net.IPv4Mask(255, 255, 255, 0)); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		s.arpCache.updateLocked(dst, net.HardwareAddr{1, 2, 3, 4, 5, 6}, time.Now())
		s.mu.Unlock()
		if err := s.sendIPv4Frame(dst, []byte("payload")); err != ErrInvalidMAC {
			t.Errorf("got %v, want ErrInvalidMAC", err)
		}
		if n := len(link.snapshotSent()); n != 0 {
			t.Errorf("%d frame(s) sent despite the refusal", n)
		}
	})
	t.Run("closed stack", func(t *testing.T) {
		e := newDNSMutantEnv(t)
		e.s.Close()
		if err := e.s.sendIPv4Frame(e.dnsIP, []byte("payload")); err != ErrStackClosed {
			t.Errorf("got %v, want ErrStackClosed", err)
		}
		if n := len(e.link.snapshotSent()); n != 0 {
			t.Errorf("%d frame(s) sent by a closed stack", n)
		}
	})
}

func TestHandleICMPRefusals(t *testing.T) {
	e := newDNSMutantEnv(t)
	h := IPv4Header{Src: e.dnsIP.To4(), Dst: e.ourIP.To4()}
	noPanic(t, "handleICMP", func() {
		if err := e.s.handleICMP(h, exact([]byte{8, 0, 0})); err != ErrICMPTooShort {
			t.Errorf("short body: got %v, want ErrICMPTooShort", err)
		}
		body := MarshalICMPEcho(ICMPTypeEchoRequest, 1, 1, make([]byte, 2000))
		if err := e.s.handleICMP(h, body); err != ErrIPv4PacketTooLong {
			t.Errorf("oversized echo: got %v, want ErrIPv4PacketTooLong", err)
		}
	})
	if n := len(e.link.snapshotSent()); n != 0 {
		t.Errorf("%d frame(s) sent for refused ICMP", n)
	}
}

func TestPingOnceRefusals(t *testing.T) {
	t.Run("nil destination on a closed stack", func(t *testing.T) {
		e := newDNSMutantEnv(t)
		e.s.Close()
		if _, err := e.s.PingOnce(net.IP{1, 2, 3}, nil, time.Millisecond); err != ErrIPv4InvalidIP {
			t.Errorf("got %v, want ErrIPv4InvalidIP", err)
		}
		if _, err := e.s.PingOnce(e.dnsIP, nil, time.Millisecond); err != ErrStackClosed {
			t.Errorf("got %v, want ErrStackClosed", err)
		}
	})
	t.Run("no local address", func(t *testing.T) {
		s := New(newStubLink(net.HardwareAddr{0x52, 0x54, 0, 1, 2, 3}))
		_, err := s.PingOnce(net.IP{10, 0, 2, 3}, nil, time.Millisecond)
		if err == nil || err.Error() != "ministack: no local IPv4 address set" {
			t.Errorf("got %v, want the no-local-address error", err)
		}
	})
	t.Run("oversized payload", func(t *testing.T) {
		e := newDNSMutantEnv(t)
		_, err := e.s.PingOnce(e.dnsIP, make([]byte, 2000), time.Millisecond)
		if err != ErrIPv4PacketTooLong {
			t.Errorf("got %v, want ErrIPv4PacketTooLong", err)
		}
		e.s.mu.Lock()
		n := len(e.s.pings)
		e.s.mu.Unlock()
		if n != 0 {
			t.Errorf("%d ping waiter(s) left registered", n)
		}
		if sent := len(e.link.snapshotSent()); sent != 0 {
			t.Errorf("%d frame(s) sent for a refused ping", sent)
		}
	})
}
