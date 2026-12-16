// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause
//
// Tests that pin the refusals of dhcp4.go which a mutation sweep
// showed no test asserted.

package ministack

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// failingSendLink lets the first okSends frames through to the
// embedded stubLink and fails every later SendFrame.
type failingSendLink struct {
	*stubLink
	mu      sync.Mutex
	okSends int
	sends   int
	err     error
}

func (l *failingSendLink) SendFrame(frame []byte) error {
	l.mu.Lock()
	l.sends++
	fail := l.sends > l.okSends
	l.mu.Unlock()
	if fail {
		return l.err
	}
	return l.stubLink.SendFrame(frame)
}

func TestDHCP4ParseOptionsTruncationNeverPanics(t *testing.T) {
	noPanic(t, "tag with no length byte", func() {
		if _, err := parseDHCP4Options([]byte{dhcp4OptMessageType}); err != ErrDHCP4BadFormat {
			t.Errorf("got %v, want ErrDHCP4BadFormat", err)
		}
	})
	noPanic(t, "length past the end", func() {
		if _, err := parseDHCP4Options([]byte{dhcp4OptMessageType, 5, 1}); err != ErrDHCP4BadFormat {
			t.Errorf("got %v, want ErrDHCP4BadFormat", err)
		}
	})
}

func TestDHCP4ParseMessageRejectsMessageWithoutFullCookie(t *testing.T) {
	// Exactly the fixed header, valid cookie, zero option bytes: below
	// the dhcp4HeaderLen+4 minimum the parser requires.
	buf := make([]byte, dhcp4HeaderLen)
	buf[0] = dhcp4BootReply
	binary.BigEndian.PutUint32(buf[236:240], dhcp4MagicCookie)
	noPanic(t, "parseDHCP4Message", func() {
		if _, _, _, err := parseDHCP4Message(buf); err != ErrDHCP4BadFormat {
			t.Errorf("got %v, want ErrDHCP4BadFormat", err)
		}
	})
	// The minimum size is accepted.
	ok := make([]byte, dhcp4HeaderLen+4)
	ok[0] = dhcp4BootReply
	binary.BigEndian.PutUint32(ok[236:240], dhcp4MagicCookie)
	if _, _, _, err := parseDHCP4Message(ok); err != nil {
		t.Errorf("minimum-size message: got %v, want nil", err)
	}
}

func TestDHCP4XIDFromShortMACReturnsSeed(t *testing.T) {
	noPanic(t, "short mac", func() {
		if got := dhcp4XIDFromMAC(net.HardwareAddr{1, 2, 3, 4, 5}, 0xABCD); got != 0xABCD {
			t.Errorf("got %#x, want the seed", got)
		}
	})
}

func TestDHCP4AcquireRejectsBadMAC(t *testing.T) {
	link := newStubLink(net.HardwareAddr{1, 2, 3, 4, 5})
	s := New(link)
	s.Start()
	defer s.Close()
	noPanic(t, "DHCP4Acquire", func() {
		if _, err := s.DHCP4Acquire(80 * time.Millisecond); err != ErrInvalidMAC {
			t.Errorf("got %v, want ErrInvalidMAC", err)
		}
	})
}

func TestDHCP4AcquirePortInUseNoPanic(t *testing.T) {
	link := newStubLink(net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x5b})
	s := New(link)
	s.Start()
	defer s.Close()
	held, err := s.OpenUDP4(dhcp4ClientPort)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	noPanic(t, "DHCP4Acquire", func() {
		if _, err := s.DHCP4Acquire(80 * time.Millisecond); err == nil {
			t.Error("DHCP4Acquire succeeded with its port already open")
		}
	})
}

func TestDHCP4AcquireReportsDiscoverSendError(t *testing.T) {
	link := newStubLink(net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x5c})
	sendErr := errors.New("tx ring full")
	link.sendErr = sendErr
	s := New(link)
	s.Start()
	defer s.Close()
	_, err := s.DHCP4Acquire(80 * time.Millisecond)
	if !errors.Is(err, sendErr) {
		t.Errorf("got %v, want the send error (not a timeout)", err)
	}
}

func TestDHCP4AcquireReportsRequestSendError(t *testing.T) {
	ourMAC := net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x5d}
	stub := newStubLink(ourMAC)
	sendErr := errors.New("tx ring full")
	link := &failingSendLink{stubLink: stub, okSends: 1, err: sendErr}
	s := New(link)
	srv := newDHCP4Server(stub, ourMAC)
	srv.start()
	defer srv.stop()
	s.Start()
	defer s.Close()
	_, err := s.DHCP4Acquire(2 * time.Second)
	if !errors.Is(err, sendErr) {
		t.Errorf("got %v, want the REQUEST send error (not a timeout)", err)
	}
}

func TestDHCP4WaitForReturnsReadError(t *testing.T) {
	link := newStubLink(net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x5e})
	s := New(link)
	s.Start()
	defer s.Close()
	conn, err := s.OpenUDP4(dhcp4ClientPort)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	_, _, err = dhcp4WaitFor(conn, 1, dhcp4MsgOffer, time.Now().Add(time.Second))
	if err != ErrUDP4ConnClosed {
		t.Errorf("got %v, want ErrUDP4ConnClosed (not a timeout)", err)
	}
}
