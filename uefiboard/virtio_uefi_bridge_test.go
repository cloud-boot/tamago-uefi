// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause
//
// Tests for readerAdapter.ReadConfig16 in virtio_uefi_bridge.go: the
// 16-bit read is synthesised from two byte reads and must surface a
// failure of either one.

package uefiboard

import (
	"errors"
	"testing"
)

func TestReaderAdapterReadConfig16(t *testing.T) {
	var offs []uint8
	r := &readerAdapter{readU8: func(off uint8) (uint8, error) {
		offs = append(offs, off)
		return []uint8{0x34, 0x12}[len(offs)-1], nil
	}}
	got, err := r.ReadConfig16(0x40)
	if err != nil || got != 0x1234 {
		t.Fatalf("ReadConfig16 = (0x%x, %v), want (0x1234, nil)", got, err)
	}
	if len(offs) != 2 || offs[0] != 0x40 || offs[1] != 0x41 {
		t.Errorf("byte reads at %v, want [0x40 0x41]", offs)
	}
}

func TestReaderAdapterReadConfig16_ErrorOnEitherByte(t *testing.T) {
	boom := errors.New("config space read failed")
	for failAt := 0; failAt < 2; failAt++ {
		n := 0
		r := &readerAdapter{readU8: func(off uint8) (uint8, error) {
			n++
			if n-1 == failAt {
				return 0xFF, boom
			}
			return 0xFF, nil
		}}
		got, err := r.ReadConfig16(0)
		if !errors.Is(err, boom) || got != 0 {
			t.Errorf("failure on byte %d: ReadConfig16 = (0x%x, %v), want (0, %v)", failAt, got, err, boom)
		}
	}
}

func TestReaderAdapterReadConfig8And32Delegate(t *testing.T) {
	r := &readerAdapter{
		readU8:  func(off uint8) (uint8, error) { return off + 1, nil },
		readU32: func(off uint8) (uint32, error) { return uint32(off) * 2, nil },
	}
	if v, err := r.ReadConfig8(3); err != nil || v != 4 {
		t.Errorf("ReadConfig8 = (%d, %v), want (4, nil)", v, err)
	}
	if v, err := r.ReadConfig32(5); err != nil || v != 10 {
		t.Errorf("ReadConfig32 = (%d, %v), want (10, nil)", v, err)
	}
}
