package ministack

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// Tests that pin the refusals of arp.go that mutsweep found unpinned.

func TestARPTableEnsureLockedIsStable(t *testing.T) {
	tbl := newARPTable()
	ip := net.IP{10, 0, 0, 1}
	a := tbl.ensureLocked(ip)
	b := tbl.ensureLocked(ip)
	if a != b {
		t.Error("ensureLocked returned a fresh entry for an IP already present")
	}
	if len(tbl.entries) != 1 {
		t.Errorf("table holds %d entries, want 1", len(tbl.entries))
	}
}

func TestBuildARPPacketRefusals(t *testing.T) {
	mac := net.HardwareAddr{1, 2, 3, 4, 5, 6}
	short := net.HardwareAddr{1, 2, 3, 4, 5}
	ip := net.IP{10, 0, 0, 1}
	cases := []struct {
		name string
		sha  net.HardwareAddr
		spa  net.IP
		tha  net.HardwareAddr
		tpa  net.IP
		want error
	}{
		{"short sender MAC", short, ip, mac, ip, ErrInvalidMAC},
		{"short target MAC", mac, ip, short, ip, ErrInvalidMAC},
		{"nil sender IP", mac, nil, mac, ip, ErrIPv4InvalidIP},
		{"nil target IP", mac, ip, mac, nil, ErrIPv4InvalidIP},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			noPanic(t, tc.name, func() {
				pkt, err := buildARPPacket(ARPOpRequest, tc.sha, tc.spa, tc.tha, tc.tpa)
				if err != tc.want || pkt != nil {
					t.Errorf("got (%v, %v), want (nil, %v)", pkt, err, tc.want)
				}
			})
		})
	}
}

func TestParseARPRefusals(t *testing.T) {
	mac := net.HardwareAddr{1, 2, 3, 4, 5, 6}
	ip := net.IP{10, 0, 0, 1}
	good, err := buildARPPacket(ARPOpRequest, mac, ip, mac, ip)
	if err != nil {
		t.Fatal(err)
	}
	with := func(i int, v byte) []byte {
		b := append([]byte(nil), good...)
		b[i] = v
		return b
	}
	cases := []struct {
		name string
		pkt  []byte
	}{
		{"empty", exact([]byte{})},
		{"27 bytes", exact(append([]byte(nil), good[:27]...))},
		{"bad HTYPE", with(1, 9)},
		{"bad PTYPE", with(3, 0x01)},
		{"bad HLN", with(4, 7)},
		{"bad PLN", with(5, 5)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			noPanic(t, tc.name, func() {
				if _, _, _, _, _, err := parseARP(tc.pkt); err != ErrARPInvalidPacket {
					t.Errorf("got %v, want ErrARPInvalidPacket", err)
				}
			})
		})
	}
	if _, _, _, _, _, err := parseARP(good); err != nil {
		t.Errorf("a well-formed packet was refused: %v", err)
	}
}

func TestResolveARPRefusals(t *testing.T) {
	mac := net.HardwareAddr{0x52, 0x54, 0, 1, 2, 3}
	var mu sync.Mutex
	t.Run("nil target", func(t *testing.T) {
		link := newStubLink(mac)
		noPanic(t, "nil target", func() {
			_, err := resolveARP(&mu, newARPTable(), link, mac, net.IP{10, 0, 0, 2}, nil, 20*time.Millisecond)
			if err != ErrIPv4InvalidIP {
				t.Errorf("got %v, want ErrIPv4InvalidIP", err)
			}
		})
	})
	t.Run("nil source IP sends nothing", func(t *testing.T) {
		link := newStubLink(mac)
		_, err := resolveARP(&mu, newARPTable(), link, mac, nil, net.IP{10, 0, 0, 1}, 20*time.Millisecond)
		if err != ErrIPv4InvalidIP {
			t.Errorf("got %v, want ErrIPv4InvalidIP", err)
		}
		if n := len(link.snapshotSent()); n != 0 {
			t.Errorf("%d frame(s) sent despite the refusal", n)
		}
	})
	t.Run("link send error", func(t *testing.T) {
		link := newStubLink(mac)
		boom := errors.New("link down")
		link.sendErr = boom
		_, err := resolveARP(&mu, newARPTable(), link, mac, net.IP{10, 0, 0, 2}, net.IP{10, 0, 0, 1}, 20*time.Millisecond)
		if err != boom {
			t.Errorf("got %v, want the link's send error", err)
		}
	})
}

func TestHandleARPFrameRefusesMalformed(t *testing.T) {
	mac := net.HardwareAddr{0x52, 0x54, 0, 1, 2, 3}
	link := newStubLink(mac)
	for _, n := range []int{0, 10, 27} {
		// A fresh mutex per case: an aborted call would leave it locked.
		var mu sync.Mutex
		noPanic(t, "handleARPFrame", func() {
			err := handleARPFrame(&mu, newARPTable(), link, mac, net.IP{10, 0, 0, 2}, make([]byte, n))
			if err != ErrARPInvalidPacket {
				t.Errorf("%d bytes: got %v, want ErrARPInvalidPacket", n, err)
			}
		})
	}
	if n := len(link.snapshotSent()); n != 0 {
		t.Errorf("%d frame(s) sent for malformed input", n)
	}
}
