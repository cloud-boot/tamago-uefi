package ministack

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// Tests that pin the refusals of ipv4.go, udp4.go, ethernet.go and
// icmp4.go that mutsweep found unpinned.
//
// The file name starts with "a_" on purpose: go runs test files in
// alphabetical order and mutsweep -failfast stops at the first failure,
// so these assertions must run before the older tests that abort on a
// deleted guard (otherwise the verdict is "caught by PANIC").

func TestParseIPv4RefusesShort(t *testing.T) {
	noPanic(t, "ParseIPv4", func() {
		if _, _, err := ParseIPv4(exact([]byte{})); err != ErrIPv4HeaderTooShort {
			t.Errorf("empty: got %v, want ErrIPv4HeaderTooShort", err)
		}
		// Version nibble 6 AND shorter than a header: the length check
		// comes first.
		if _, _, err := ParseIPv4(exact([]byte{0x60})); err != ErrIPv4HeaderTooShort {
			t.Errorf("1 byte: got %v, want ErrIPv4HeaderTooShort", err)
		}
		if _, _, err := ParseIPv4(exact(make([]byte, IPv4HeaderLen-1))); err != ErrIPv4HeaderTooShort {
			t.Errorf("19 bytes: got %v, want ErrIPv4HeaderTooShort", err)
		}
	})
}

func TestSubnetContainsRefusesShortSlices(t *testing.T) {
	full := net.IP{10, 0, 0, 1}
	mask := net.IPMask{255, 255, 255, 0}
	noPanic(t, "subnetContains", func() {
		if subnetContains(exact([]byte{10, 0, 0}), mask, full) {
			t.Error("3-byte local accepted")
		}
		if subnetContains(full, exact([]byte{255, 255, 255}), full) {
			t.Error("3-byte mask accepted")
		}
		if subnetContains(full, mask, exact([]byte{10, 0, 0})) {
			t.Error("3-byte target accepted")
		}
		if subnetContains(nil, mask, full) || subnetContains(full, nil, full) || subnetContains(full, mask, nil) {
			t.Error("nil operand accepted")
		}
		if !subnetContains(full, mask, net.IP{10, 0, 0, 200}) {
			t.Error("same-subnet target refused")
		}
	})
}

func TestParseUDP4Refusals(t *testing.T) {
	src, dst := net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}
	hdr := func(length uint16, total int) []byte {
		b := make([]byte, total)
		binary.BigEndian.PutUint16(b[4:6], length)
		return b
	}
	cases := []struct {
		name string
		pkt  []byte
		want error
	}{
		{"7 bytes", exact(make([]byte, 7)), ErrUDP4HeaderTooShort},
		{"length below header", hdr(7, 12), ErrUDP4BadLength},
		{"length above packet", hdr(13, 12), ErrUDP4BadLength},
		{"length exactly the header", hdr(8, 12), nil},
		{"length exactly the packet", hdr(12, 12), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			noPanic(t, tc.name, func() {
				_, _, err := ParseUDP4(src, dst, tc.pkt)
				if err != tc.want {
					t.Errorf("got %v, want %v", err, tc.want)
				}
			})
		})
	}
}

func TestParseEthernetRefusesShort(t *testing.T) {
	noPanic(t, "ParseEthernet", func() {
		if _, err := ParseEthernet(exact(make([]byte, EthernetHeaderLen-1))); err != ErrFrameTooShort {
			t.Errorf("13 bytes: got %v, want ErrFrameTooShort", err)
		}
		if _, err := ParseEthernet(exact(make([]byte, EthernetHeaderLen))); err != nil {
			t.Errorf("14 bytes: got %v, want nil", err)
		}
	})
}

func TestParseICMPEchoRefusesShort(t *testing.T) {
	noPanic(t, "ParseICMPEcho", func() {
		for _, n := range []int{0, 7} {
			if _, err := ParseICMPEcho(exact(make([]byte, n))); err != ErrICMPTooShort {
				t.Errorf("%d bytes: got %v, want ErrICMPTooShort", n, err)
			}
		}
	})
}

func TestUDP4ConnReadFromAfterClose(t *testing.T) {
	e := newDNSMutantEnv(t)
	c, err := e.s.OpenUDP4(9000)
	if err != nil {
		t.Fatal(err)
	}
	c.deliver(udp4Datagram{Payload: []byte("late")})
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	n, addr, err := c.ReadFrom(make([]byte, 16))
	if err != ErrUDP4ConnClosed || n != 0 || addr != nil {
		t.Errorf("got (%d, %v, %v), want (0, nil, ErrUDP4ConnClosed)", n, addr, err)
	}
}

func TestUDP4ConnCloseWakesBlockedReader(t *testing.T) {
	e := newDNSMutantEnv(t)
	c, err := e.s.OpenUDP4(9001)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := c.ReadFrom(make([]byte, 16))
		done <- err
	}()
	// Let the reader block, then close under it.
	time.Sleep(100 * time.Millisecond)
	c.Close()
	if err := <-done; err != ErrUDP4ConnClosed {
		t.Errorf("got %v, want ErrUDP4ConnClosed", err)
	}
}

func TestUDP4ConnMisuseDoesNotAbort(t *testing.T) {
	e := newDNSMutantEnv(t)
	c, err := e.s.OpenUDP4(9002)
	if err != nil {
		t.Fatal(err)
	}
	noPanic(t, "WriteTo with a TCP address", func() {
		err := c.WriteTo([]byte("x"), &net.TCPAddr{IP: net.IP{10, 0, 2, 3}, Port: 53})
		if err != ErrUDP4InvalidAddr {
			t.Errorf("got %v, want ErrUDP4InvalidAddr", err)
		}
	})
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	noPanic(t, "second Close", func() {
		if err := c.Close(); err != nil {
			t.Errorf("second Close: %v", err)
		}
	})
	noPanic(t, "deliver after Close", func() {
		c.deliver(udp4Datagram{Payload: []byte("x")})
	})
}
