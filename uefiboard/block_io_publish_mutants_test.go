// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause
//
// Tests that turn two mutants of blockIOReadBlocksGo into wrong
// answers (an assertion failing), not crashes or luck.

package uefiboard

import (
	"math/bits"
	"runtime/debug"
	"testing"
)

// TestBlockIOReadBlocksGo_NullBufferNoFault asserts the NULL-buffer
// refusal WITHOUT dereferencing it: with the guard deleted the copy
// loop faults at address 0, which is turned into a recovered panic
// here and reported as a wrong answer.
func TestBlockIOReadBlocksGo_NullBufferNoFault(t *testing.T) {
	body := make([]byte, 1024)
	this := blockIOInstallTestEntry(t, body)
	old := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(old)
	var got uintptr
	faulted := func() (p any) {
		defer func() { p = recover() }()
		got = blockIOReadBlocksGo(this, 1, 0, uintptr(BlockIOLogicalBlockSize), 0)
		return nil
	}()
	if faulted != nil {
		t.Fatalf("blockIOReadBlocksGo(buf=NULL) dereferenced NULL (%v), want EFI_INVALID_PARAMETER", faulted)
	}
	if got != blockIOEFIInvalidParameter {
		t.Errorf("blockIOReadBlocksGo(buf=NULL) = 0x%x, want EFI_INVALID_PARAMETER", got)
	}
}

// TestBlockIOReadBlocksGo_WrappedLBARejected: lba*BlockSize wraps to 0
// for lba = 1<<(bits-9); the read must be refused, not served from
// block 0.
func TestBlockIOReadBlocksGo_WrappedLBARejected(t *testing.T) {
	body := make([]byte, 1024)
	for i := range body {
		body[i] = 0xAB
	}
	this := blockIOInstallTestEntry(t, body)
	dst := make([]byte, BlockIOLogicalBlockSize)
	lba := uintptr(1) << (bits.UintSize - 9) // lba*512 == 2^UintSize == 0
	got := blockIOReadBlocksGo(this, 1, lba, uintptr(BlockIOLogicalBlockSize), addr(pin(&dst[0])))
	if got != blockIOEFIInvalidParameter {
		t.Errorf("blockIOReadBlocksGo(lba=2^%d) = 0x%x, want EFI_INVALID_PARAMETER",
			bits.UintSize-9, got)
	}
	if dst[0] != 0 {
		t.Errorf("a refused read still wrote into the buffer: dst[0]=0x%x", dst[0])
	}
}
