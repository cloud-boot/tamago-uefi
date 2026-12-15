// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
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

	// Raw superblock fields efiboot's libsa uses directly (ufs.Open derives
	// them itself, so only the raw bytes pin patchLegacyGeometry). Values
	// are newfs's for 16 KiB blocks and 2 KiB fragments (fs.h).
	sb := slice[sbOffsetUFS2:]
	for _, f := range []struct {
		name string
		got  uint64
		want uint64
	}{
		{"fs_magic", uint64(le.Uint32(sb[1372:])), fsMagicUFS2},
		{"fs_bmask", uint64(le.Uint32(sb[72:])), 0xFFFFC000},
		{"fs_fmask", uint64(le.Uint32(sb[76:])), 0xFFFFF800},
		{"fs_fragshift", uint64(le.Uint32(sb[96:])), 3},
		{"fs_qbmask", le.Uint64(sb[1336:]), 16383},
		{"fs_qfmask", le.Uint64(sb[1344:]), 2047},
	} {
		if f.got != f.want {
			t.Errorf("%s = %#x, want %#x", f.name, f.got, f.want)
		}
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

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("error = %v, want one containing %q", err, sub)
	}
}

func TestBuildDiskRejects(t *testing.T) {
	_, err := buildDisk(make([]byte, 100), []byte{1}, "")
	wantErr(t, err, "no MBR signature")
	short := fakeMiniroot()
	short[510] = 0 // signature byte wrong, image long enough
	_, err = buildDisk(short, []byte{1}, "")
	wantErr(t, err, "no MBR signature")
	m := fakeMiniroot()
	m[446+4] = 0
	_, err = buildDisk(m, []byte{1}, "")
	wantErr(t, err, "no EF or A6")
	m = fakeMiniroot()
	m[446+16*3+4] = 0
	_, err = buildDisk(m, []byte{1}, "")
	wantErr(t, err, "no EF or A6")
	_, err = buildDisk(fakeMiniroot(), nil, "")
	wantErr(t, err, "kernel size out of range")

	// A6 slice starting inside the ESP.
	m = fakeMiniroot()
	binary.LittleEndian.PutUint32(m[446+16*3+8:], 100)
	_, err = buildDisk(m, []byte{1}, "")
	wantErr(t, err, "overlaps the ESP")
	// A6 slice starting past the end of the image.
	m = fakeMiniroot()
	binary.LittleEndian.PutUint32(m[446+16*3+8:], 5000)
	_, err = buildDisk(m, []byte{1}, "")
	wantErr(t, err, "overlaps the ESP or lies past")

	// ESP start+size wraps uint32 to 0x100, below the A6 start: must still
	// be an overlap.
	m = fakeMiniroot()
	binary.LittleEndian.PutUint32(m[446+8:], 0xFFFFFF00)
	binary.LittleEndian.PutUint32(m[446+12:], 0x200)
	_, err = buildDisk(m, []byte{1}, "")
	wantErr(t, err, "overlaps the ESP")

	// No UFS2 magic: the patch refuses to write.
	wantErr(t, patchLegacyGeometry(make([]byte, 2000)), "fs_magic")
	wantErr(t, patchLegacyGeometry(make([]byte, 10)), "fs_magic")

	// A boot.conf larger than the slice slack makes the file system step fail.
	_, err = buildDisk(fakeMiniroot(), make([]byte, 1<<20), strings.Repeat("x", 12<<20))
	wantErr(t, err, "mkdisk: write /etc/boot.conf")
}

func TestMemDiskBounds(t *testing.T) {
	m := &memDisk{b: make([]byte, 8)}
	buf := make([]byte, 4)
	if n, err := m.ReadAt(buf, 6); err == nil || n != 2 {
		t.Fatalf("short read: n=%d err=%v", n, err)
	}
	if n, err := m.ReadAt(buf, 4); err != nil || n != 4 {
		t.Fatalf("exact read: n=%d err=%v", n, err)
	}
	if _, err := m.ReadAt(buf, 9); err == nil {
		t.Fatal("read past end accepted")
	}
	if _, err := m.ReadAt(buf, -1); err == nil {
		t.Fatal("negative read offset accepted")
	}
	if n, err := m.ReadAt(buf[:0], 8); err != nil || n != 0 {
		t.Fatalf("empty read at end: n=%d err=%v", n, err)
	}
	if _, err := m.WriteAt(buf, 5); err == nil {
		t.Fatal("write past end accepted")
	}
	if _, err := m.WriteAt(buf, -1); err == nil {
		t.Fatal("negative write offset accepted")
	}
	if n, err := m.WriteAt(buf, 4); err != nil || n != 4 {
		t.Fatalf("exact write: n=%d err=%v", n, err)
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	mr := filepath.Join(dir, "mr.img")
	k := filepath.Join(dir, "bsd")
	out := filepath.Join(dir, "out.img")
	if err := os.WriteFile(mr, fakeMiniroot(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k, make([]byte, 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(filepath.Join(dir, "missing"), k, out, ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing miniroot: %v", err)
	}
	if err := run(mr, filepath.Join(dir, "missing"), out, ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing kernel: %v", err)
	}
	if err := os.WriteFile(k, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	wantErr(t, run(mr, k, out, ""), "kernel size out of range")
	if err := os.WriteFile(k, make([]byte, 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(mr, k, out, DefaultBootConf); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(out); err != nil || st.Size() == 0 {
		t.Fatalf("no output written: %v", err)
	}
}
