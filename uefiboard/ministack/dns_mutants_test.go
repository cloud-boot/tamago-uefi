package ministack

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// Tests that pin the refusals of dns.go that mutsweep found unpinned:
// every case below feeds the guarded input and asserts the exact error,
// so deleting the guard changes the answer (or aborts the call).

// exact clips the capacity of b to its length, so that an out-of-range
// slice expression on the result aborts instead of silently reading the
// spare capacity of a larger backing array.
func exact(b []byte) []byte { return b[:len(b):len(b)] }

func dnsTestHeader(id, flags, qd, an uint16) []byte {
	b := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(b[0:2], id)
	binary.BigEndian.PutUint16(b[2:4], flags)
	binary.BigEndian.PutUint16(b[4:6], qd)
	binary.BigEndian.PutUint16(b[6:8], an)
	return b
}

func TestDNSIDFromMACShortMAC(t *testing.T) {
	noPanic(t, "dnsIDFromMAC", func() {
		got := dnsIDFromMAC(net.HardwareAddr{1, 2, 3}, dnsQueryRoot, 7)
		if want := dnsQueryRoot ^ 7; got != want {
			t.Errorf("short MAC: got %#x, want %#x", got, want)
		}
		got = dnsIDFromMAC(net.HardwareAddr{1, 2, 3, 4, 5}, dnsQueryRoot, 7)
		if want := dnsQueryRoot ^ 7; got != want {
			t.Errorf("5-byte MAC: got %#x, want %#x", got, want)
		}
	})
}

func TestParseDNSNameRefusesTruncation(t *testing.T) {
	cases := []struct {
		name string
		pkt  []byte
	}{
		{"label ends exactly at the end, no terminator", exact([]byte{3, 'a', 'b', 'c'})},
		{"label longer than the packet", exact([]byte{5, 'a'})},
		{"pointer in the last byte", exact([]byte{0xC0})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			noPanic(t, tc.name, func() {
				_, _, err := parseDNSName(tc.pkt, 0)
				if err != ErrDNSBadFormat {
					t.Errorf("got %v, want ErrDNSBadFormat", err)
				}
			})
		})
	}
}

// dnsPointerChain returns a packet holding the name "a" and a chain of
// n compression pointers, each aimed at the previous one, plus the
// offset of the last pointer.
func dnsPointerChain(n int) ([]byte, int) {
	pkt := []byte{1, 'a', 0}
	prev := 0
	for i := 0; i < n; i++ {
		off := len(pkt)
		pkt = append(pkt, 0xC0|byte(prev>>8), byte(prev))
		prev = off
	}
	return exact(pkt), prev
}

func TestParseDNSNamePointerChainBound(t *testing.T) {
	// 16 pointers are followed; the 17th is a loop. A finite chain makes
	// the bound observable: without it the 17-pointer name parses.
	pkt, start := dnsPointerChain(16)
	name, end, err := parseDNSName(pkt, start)
	if err != nil || name != "a" || end != start+2 {
		t.Errorf("16 pointers: got (%q, %d, %v), want (\"a\", %d, nil)", name, end, err, start+2)
	}
	pkt, start = dnsPointerChain(17)
	if _, _, err := parseDNSName(pkt, start); err != ErrDNSCompressLoop {
		t.Errorf("17 pointers: got %v, want ErrDNSCompressLoop", err)
	}
}

func TestParseDNSAnswerForARefusesMalformed(t *testing.T) {
	const id = 0x1234
	resp := uint16(dnsFlagResponse)
	hdr := func(qd, an uint16) []byte { return dnsTestHeader(id, resp, qd, an) }
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return exact(out)
	}
	rr := func(rtype, rdlen uint16) []byte {
		b := make([]byte, 10)
		binary.BigEndian.PutUint16(b[0:2], rtype)
		binary.BigEndian.PutUint16(b[2:4], 1)
		binary.BigEndian.PutUint16(b[8:10], rdlen)
		return b
	}
	cases := []struct {
		name string
		pkt  []byte
		want error
	}{
		{"11 bytes, header incomplete", exact(hdr(0, 0)[:11]), ErrDNSBadFormat},
		{"question name truncated", cat(hdr(1, 0), []byte{5, 'a'}), ErrDNSBadFormat},
		{"question without QTYPE/QCLASS", cat(hdr(1, 0), []byte{0}), ErrDNSBadFormat},
		{"question exactly fits", cat(hdr(1, 0), []byte{0}, []byte{0, 1, 0, 1}), ErrDNSEmptyAnswer},
		{"answer name truncated", cat(hdr(0, 1), []byte{5, 'a'}), ErrDNSBadFormat},
		{"answer fixed part truncated", cat(hdr(0, 1), []byte{0}, []byte{1, 2, 3, 4, 5}), ErrDNSBadFormat},
		{"answer fixed part exactly fits", cat(hdr(0, 1), []byte{0}, rr(5, 0)), ErrDNSEmptyAnswer},
		{"A record data truncated", cat(hdr(0, 1), []byte{0}, rr(1, 4), []byte{1, 2}), ErrDNSBadFormat},
		{"other record data truncated", cat(hdr(0, 1), []byte{0}, rr(5, 100)), ErrDNSBadFormat},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			noPanic(t, tc.name, func() {
				ip, err := parseDNSAnswerForA(tc.pkt, id)
				if err != tc.want || ip != nil {
					t.Errorf("got (%v, %v), want (nil, %v)", ip, err, tc.want)
				}
			})
		})
	}
}

type dnsMutantEnv struct {
	s      *Stack
	link   *stubLink
	ourMAC net.HardwareAddr
	ourIP  net.IP
	srvMAC net.HardwareAddr
	dnsIP  net.IP
}

// newDNSMutantEnv returns a stack with a /24 address and the DNS
// server's MAC already cached, so ResolveA needs no ARP exchange. The
// stack is not Started: the inline pump of ResolveA is the only reader.
func newDNSMutantEnv(t *testing.T) *dnsMutantEnv {
	t.Helper()
	e := &dnsMutantEnv{
		ourMAC: net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x90},
		ourIP:  net.IPv4(10, 0, 2, 15),
		srvMAC: net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03},
		dnsIP:  net.IPv4(10, 0, 2, 3),
	}
	e.link = newStubLink(e.ourMAC)
	e.s = New(e.link)
	e.s.SetARPTimeout(20 * time.Millisecond)
	if err := e.s.SetIPv4Address(e.ourIP, net.IPv4Mask(255, 255, 255, 0)); err != nil {
		t.Fatal(err)
	}
	e.s.mu.Lock()
	e.s.arpCache.updateLocked(e.dnsIP.To4(), e.srvMAC, time.Now())
	e.s.mu.Unlock()
	return e
}

func (e *dnsMutantEnv) replyFrame(t *testing.T, dstPort uint16, dns []byte) []byte {
	t.Helper()
	udp, err := MarshalUDP4(e.dnsIP.To4(), e.ourIP.To4(), 53, dstPort, dns)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := MarshalIPv4(e.dnsIP.To4(), e.ourIP.To4(), IPProtoUDP, 1, udp)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := MarshalEthernet(e.ourMAC, e.srvMAC, EtherTypeIPv4, ip)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestResolveAReturnsServerRcode(t *testing.T) {
	e := newDNSMutantEnv(t)
	id := dnsIDFromMAC(e.ourMAC, dnsQueryRoot, dnsClientPortLow)
	e.link.inject(e.replyFrame(t, dnsClientPortLow, dnsTestHeader(id, dnsFlagResponse|3, 0, 0)))
	ip, err := e.s.ResolveA("example.com", e.dnsIP, 2*time.Second)
	if err != ErrDNSRcode || ip != nil {
		t.Errorf("got (%v, %v), want (nil, ErrDNSRcode)", ip, err)
	}
}

func TestResolveATimeoutIsErrDNSTimeout(t *testing.T) {
	e := newDNSMutantEnv(t)
	_, err := e.s.ResolveA("example.com", e.dnsIP, 60*time.Millisecond)
	if err != ErrDNSTimeout {
		t.Errorf("got %v, want ErrDNSTimeout", err)
	}
}

func TestResolveAReturnsSendError(t *testing.T) {
	e := newDNSMutantEnv(t)
	boom := errors.New("link down")
	e.link.sendErr = boom
	_, err := e.s.ResolveA("example.com", e.dnsIP, 60*time.Millisecond)
	if err != boom {
		t.Errorf("got %v, want the link's send error", err)
	}
}

func TestResolveAReturnsReadError(t *testing.T) {
	e := newDNSMutantEnv(t)
	type result struct {
		err error
		dt  time.Duration
	}
	done := make(chan result, 1)
	go func() {
		start := time.Now()
		_, err := e.s.ResolveA("example.com", e.dnsIP, 3*time.Second)
		done <- result{err, time.Since(start)}
	}()
	// Close the query socket under ResolveA's feet: the read then fails
	// with something other than a timeout, which must be reported at once.
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.s.mu.Lock()
		c := e.s.udp4Conns[dnsClientPortLow]
		e.s.mu.Unlock()
		if c != nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ResolveA never opened its socket")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case r := <-done:
		if r.err != ErrUDP4ConnClosed {
			t.Errorf("got %v after %v, want ErrUDP4ConnClosed", r.err, r.dt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ResolveA did not return")
	}
}

func TestResolveAAllPortsBusy(t *testing.T) {
	e := newDNSMutantEnv(t)
	for i := uint16(0); i < 1024; i++ {
		if _, err := e.s.OpenUDP4(dnsClientPortLow + i); err != nil {
			t.Fatal(err)
		}
	}
	noPanic(t, "ResolveA with every port busy", func() {
		_, err := e.s.ResolveA("example.com", e.dnsIP, 60*time.Millisecond)
		if err != ErrUDP4PortInUse {
			t.Errorf("got %v, want ErrUDP4PortInUse", err)
		}
	})
}
