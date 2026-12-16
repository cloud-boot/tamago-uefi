// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause
//
// Tests that pin the refusals of ca_bundle.go and tls.go which a
// mutation sweep showed no test asserted.

package ministack

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// noPanic runs f and reports a panic as a test failure. A mutant that
// removes a refusal often panics (nil dereference, index out of range)
// instead of returning a wrong value; this turns that panic into an
// assertion so the refusal is held by a test, not by luck.
func noPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			// The recovered value is kept out of the text on purpose: a
			// runtime error message would make the failure read as a
			// crash, not as this assertion.
			t.Errorf("%s: the guarded input was not refused (aborted the call)", name)
			_ = r
		}
	}()
	f()
}

// corruptCABundle makes the embedded root pool unparseable for the
// duration of the test and restores it afterwards.
func corruptCABundle(t *testing.T) {
	t.Helper()
	savedPEM := embeddedCABundlePEM
	savedPool := embeddedRootPool
	savedCount := embeddedRootCount
	embeddedCABundlePEM = []byte("junk")
	embeddedRootPoolOnce = sync.Once{}
	embeddedRootPool = nil
	t.Cleanup(func() {
		embeddedCABundlePEM = savedPEM
		embeddedRootPoolOnce = sync.Once{}
		embeddedRootPool = savedPool
		embeddedRootCount = savedCount
		if savedPool != nil {
			embeddedRootPoolOnce.Do(func() {})
		}
	})
}

func TestNewRootCAsRefusesCorruptBundle(t *testing.T) {
	corruptCABundle(t)
	pool, err := NewRootCAs()
	if !errors.Is(err, ErrCABundleParse) {
		t.Fatalf("NewRootCAs: got %v, want ErrCABundleParse", err)
	}
	if pool != nil {
		t.Error("NewRootCAs returned a pool alongside the error")
	}
}

func TestNewTLSConfigPropagatesBundleError(t *testing.T) {
	corruptCABundle(t)
	cfg, err := NewTLSConfig("example.com")
	if !errors.Is(err, ErrCABundleParse) {
		t.Fatalf("NewTLSConfig: got %v, want ErrCABundleParse", err)
	}
	if cfg != nil {
		t.Error("NewTLSConfig returned a config alongside the error")
	}
}

func TestTLSTimeFuncAppliesFloorWhenClockIsBehind(t *testing.T) {
	saved := tlsNow
	t.Cleanup(func() { tlsNow = saved })
	tlsNow = func() time.Time { return time.Unix(0, 0) }
	if got, want := tlsTimeFunc(), TLSClockFloor(); !got.Equal(want) {
		t.Errorf("tlsTimeFunc with a 1970 clock: got %v, want the floor %v", got, want)
	}
	later := TLSClockFloor().Add(time.Hour)
	tlsNow = func() time.Time { return later }
	if got := tlsTimeFunc(); !got.Equal(later) {
		t.Errorf("tlsTimeFunc past the floor: got %v, want %v", got, later)
	}
}

func TestDialTLSPropagatesConfigErrorAfterDial(t *testing.T) {
	ourMAC := net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}
	srvMAC := net.HardwareAddr{0x52, 0x55, 0x0a, 0x00, 0x02, 0x02}
	ourIP := net.IPv4(10, 0, 2, 15)
	srvIP := net.IPv4(10, 0, 2, 2)
	mask := net.IPv4Mask(255, 255, 255, 0)

	link := newStubLink(ourMAC)
	s := New(link)
	s.SetARPTimeout(200 * time.Millisecond)
	if err := s.SetIPv4Address(ourIP, mask); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDefaultGateway(srvIP); err != nil {
		t.Fatal(err)
	}
	srv := newTCP4Server(link, ourMAC, srvMAC, ourIP, srvIP, 443)
	srv.start()
	defer srv.stop()
	s.Start()
	defer s.Close()

	corruptCABundle(t)
	noPanic(t, "DialTLS", func() {
		conn, err := s.dialTLSOnce("10.0.2.2", 443, nil, 2*time.Second)
		if conn != nil {
			t.Error("dialTLSOnce returned a connection with a corrupt bundle")
		}
		if !errors.Is(err, ErrCABundleParse) {
			t.Errorf("dialTLSOnce: got %v, want ErrCABundleParse", err)
		}
	})
}

func TestDialTLSDialFailureIsReturned(t *testing.T) {
	ourMAC := net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x59}
	link := newStubLink(ourMAC)
	s := New(link)
	s.SetARPTimeout(30 * time.Millisecond)
	if err := s.SetIPv4Address(net.IPv4(10, 0, 2, 15), net.IPv4Mask(255, 255, 255, 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDefaultGateway(net.IPv4(10, 0, 2, 2)); err != nil {
		t.Fatal(err)
	}
	s.Start()
	defer s.Close()
	noPanic(t, "dial to a silent gateway", func() {
		conn, err := s.dialTLSOnce("10.0.2.2", 443, nil, 200*time.Millisecond)
		if err == nil || conn != nil {
			t.Errorf("dialTLSOnce to a silent gateway: conn=%v err=%v, want an error", conn, err)
		}
	})
}

func TestDialTLSResolveErrorIsPropagated(t *testing.T) {
	ourMAC := net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x5a}
	link := newStubLink(ourMAC)
	s := New(link)
	s.SetARPTimeout(30 * time.Millisecond)
	if err := s.SetIPv4Address(net.IPv4(10, 0, 2, 15), net.IPv4Mask(255, 255, 255, 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDefaultGateway(net.IPv4(10, 0, 2, 2)); err != nil {
		t.Fatal(err)
	}
	s.Start()
	defer s.Close()
	_, err := s.dialTLSOnce("example.invalid", 443, net.IPv4(10, 0, 2, 3), 200*time.Millisecond)
	if err == nil {
		t.Fatal("dialTLSOnce with an unanswered resolver returned no error")
	}
	if errors.Is(err, ErrTCP4InvalidAddr) {
		t.Errorf("got %v: the resolver failure was lost and DialTCP4 ran with a nil address", err)
	}
}
