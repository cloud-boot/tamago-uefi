// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"

	"github.com/go-filesystems/ufs"
)

// fakeMiniroot is an MBR with an ESP at LBA 64 (960 sectors) and an OpenBSD
// slice at LBA 1024, the shape of the real miniroot80.img.
func fakeMiniroot() []byte {
	img := make([]byte, 1024*sector)
	put := func(i int, typ byte, start, size uint32) {
		e := img[446+16*i:]
		e[4] = typ
		binary.LittleEndian.PutUint32(e[8:], start)
		binary.LittleEndian.PutUint32(e[12:], size)
	}
	put(0, mbrTypeESP, 64, 960)
	put(3, mbrTypeOpenBS, 1024, 10368)
	img[510], img[511] = 0x55, 0xAA
	copy(img[64*sector:], "ESP-MARKER")
	return img
}

func TestBuildDisk(t *testing.T) {
	kernel := make([]byte, 3<<20+123)
	rand.New(rand.NewSource(1)).Read(kernel)
	img, err := buildDisk(fakeMiniroot(), kernel, DefaultBootConf)
	if err != nil {
		t.Fatal(err)
	}
	parts, err := readMBR(img)
	if err != nil {
		t.Fatal(err)
	}
	if parts[0].typ != mbrTypeESP || !bytes.HasPrefix(img[64*sector:], []byte("ESP-MARKER")) {
		t.Fatalf("ESP not preserved: %+v", parts[0])
	}
	a := parts[3]
	if a.typ != mbrTypeOpenBS || a.start != 1024 || int(a.start+a.size)*sector != len(img) {
		t.Fatalf("A6 slice does not span the image: %+v, image %d bytes", a, len(img))
	}
	slice := img[int(a.start)*sector:]

	// Label: magic twice, checksum xors to zero over the used words.
	lbl := slice[sector : 2*sector]
	le := binary.LittleEndian
	if le.Uint32(lbl[0:]) != diskMagic || le.Uint32(lbl[132:]) != diskMagic {
		t.Fatal("bad disklabel magic")
	}
	var x uint16
	for i := 0; i < labelPartOff+16*int(le.Uint16(lbl[138:])); i += 2 {
		x ^= le.Uint16(lbl[i:])
	}
	if x != 0 {
		t.Fatalf("label checksum: xor of all words = %#x, want 0", x)
	}
	pa := lbl[labelPartOff:]
	if le.Uint32(pa[0:]) != a.size || le.Uint32(pa[4:]) != a.start || pa[12] != fsBSDFFS || pa[13] != 0x14 {
		t.Fatalf("partition a entry wrong: % x", pa[:16])
	}
	if le.Uint32(lbl[60:]) != uint32(len(img)/sector) {
		t.Fatal("d_secperunit != image sectors")
	}

	// Root: UFS2 superblock readable, files present byte for byte.
	fs, err := ufs.Open(bytes.NewReader(slice), int64(len(slice)))
	if err != nil {
		t.Fatalf("ufs.Open: %v", err)
	}
	got, err := fs.ReadFile("/bsd")
	if err != nil || !bytes.Equal(got, kernel) {
		t.Fatalf("/bsd mismatch: err=%v len=%d", err, len(got))
	}
	conf, err := fs.ReadFile("/etc/boot.conf")
	if err != nil || string(conf) != DefaultBootConf {
		t.Fatalf("boot.conf = %q, %v", conf, err)
	}
}

func TestBuildDiskRejects(t *testing.T) {
	if _, err := buildDisk(make([]byte, 100), []byte{1}, ""); err == nil {
		t.Fatal("no MBR accepted")
	}
	m := fakeMiniroot()
	m[446+4] = 0
	if _, err := buildDisk(m, []byte{1}, ""); err == nil {
		t.Fatal("miniroot without ESP accepted")
	}
	if _, err := buildDisk(fakeMiniroot(), nil, ""); err == nil {
		t.Fatal("empty kernel accepted")
	}
}
