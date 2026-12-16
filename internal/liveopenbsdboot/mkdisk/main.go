// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause
//
// mkdisk builds the OpenBSD amd64 boot disk the phase-3 OpenBSD probe
// publishes through EFI_BLOCK_IO_PROTOCOL.
//
// Layout (what OpenBSD's efiboot expects, sys/arch/amd64/stand/efiboot):
//
//	LBA 0            MBR: partition 1 = type EF (ESP), partition 4 = type A6 (OpenBSD)
//	LBA 64..1023     ESP, FAT, holds \EFI\BOOT\BOOTX64.EFI (copied from the
//	                 OpenBSD miniroot image, byte for byte)
//	LBA 1024..       OpenBSD partition: LBA +1 holds the BSD disklabel
//	                 (sys/sys/disklabel.h, DISKMAGIC 0x82564557), partition
//	                 'a' = the whole slice = an FFS2 root holding /bsd and
//	                 /etc/boot.conf.
//
// efiboot reads /etc/boot.conf from 'a' before it prompts, so a boot.conf
// that sets the serial console and runs `boot` makes the whole boot
// unattended (boot.conf(5)).
//
// The root is formatted with go-filesystems/ufs (UFS2 == FFS2, 16 KiB
// blocks, 2 KiB fragments: the geometry the label's p_fragblock encodes).
// ufs reads OpenBSD FFS1 and FFS2 but writes UFS2 only (OpenRW refuses
// UFS1), so the root is created fresh rather than patched.
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/go-filesystems/ufs"
)

const (
	sector        = 512
	mbrTypeESP    = 0xEF
	mbrTypeOpenBS = 0xA6
	diskMagic     = 0x82564557 // DISKMAGIC, sys/sys/disklabel.h
	fsBSDFFS      = 7          // FS_BSDFFS
	blockSize     = 16384
	fragSize      = 2048
	// DISKLABELV1_FFS_FRAGBLOCK(2048, 8) = ((ffs(16384)-13)<<3) | ffs(8) = 0x14.
	fragBlock    = ((15 - 13) << 3) | 4
	labelNParts  = 12
	labelPartOff = 148
	// DefaultBootConf makes the boot unattended on the serial console.
	DefaultBootConf = "stty com0 115200\nset tty com0\nboot /bsd\n"
)

// memDisk is a growable-free in-memory ReaderAt/WriterAt.
type memDisk struct{ b []byte }

func (m *memDisk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off > int64(len(m.b)) {
		return 0, errors.New("mkdisk: read out of range")
	}
	n := copy(p, m.b[off:])
	if n < len(p) {
		return n, errors.New("mkdisk: short read")
	}
	return n, nil
}

func (m *memDisk) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > int64(len(m.b)) {
		return 0, errors.New("mkdisk: write out of range")
	}
	return copy(m.b[off:], p), nil
}

type mbrPart struct {
	typ         byte
	start, size uint32
}

func readMBR(img []byte) ([4]mbrPart, error) {
	var out [4]mbrPart
	if len(img) < sector || img[510] != 0x55 || img[511] != 0xAA {
		return out, errors.New("mkdisk: no MBR signature")
	}
	for i := range out {
		e := img[446+16*i : 446+16*(i+1)]
		out[i] = mbrPart{typ: e[4], start: binary.LittleEndian.Uint32(e[8:]), size: binary.LittleEndian.Uint32(e[12:])}
	}
	return out, nil
}

// diskLabel renders a 512-byte OpenBSD label with partition a (FFS) at
// aOff/aSize and c = the whole disk. Field offsets follow struct disklabel
// in sys/sys/disklabel.h.
func diskLabel(total, aOff, aSize uint32) []byte {
	b := make([]byte, sector)
	le := binary.LittleEndian
	le.PutUint32(b[0:], diskMagic)
	le.PutUint16(b[4:], 12) // DTYPE_VND, as the OpenBSD miniroot label
	copy(b[8:24], "vnd device")
	copy(b[24:40], "fictitious")
	const spt, trk = 100, 1
	le.PutUint32(b[40:], sector)
	le.PutUint32(b[44:], spt)
	le.PutUint32(b[48:], trk)
	le.PutUint32(b[52:], total/(spt*trk))
	le.PutUint32(b[56:], spt*trk)
	le.PutUint32(b[60:], total)
	copy(b[64:72], []byte{0xc1, 0x0d, 0xb0, 0x07, 0xc1, 0x0d, 0xb0, 0x07}) // d_uid
	le.PutUint32(b[80:], aOff)                                             // d_bstart
	le.PutUint32(b[84:], total)                                            // d_bend
	le.PutUint16(b[114:], 1)                                               // d_version
	le.PutUint32(b[132:], diskMagic)
	le.PutUint16(b[138:], labelNParts)
	part := func(i int, size, off uint32, fstype, fb byte) {
		p := b[labelPartOff+16*i:]
		le.PutUint32(p[0:], size)
		le.PutUint32(p[4:], off)
		p[12] = fstype
		p[13] = fb
	}
	part(0, aSize, aOff, fsBSDFFS, fragBlock) // a
	part(2, total, 0, 0, 0)                   // c: whole disk
	le.PutUint16(b[136:], labelChecksum(b))
	return b
}

// labelChecksum is dkcksum(): xor of the 16-bit words of the label up to
// the end of the partition table, checksum field zeroed.
func labelChecksum(b []byte) uint16 {
	end := labelPartOff + 16*int(binary.LittleEndian.Uint16(b[138:]))
	var sum uint16
	for i := 0; i < end; i += 2 {
		if i == 136 {
			continue
		}
		sum ^= binary.LittleEndian.Uint16(b[i:])
	}
	return sum
}

// buildDisk lays the disk out. miniroot supplies MBR + ESP.
func buildDisk(miniroot, kernel []byte, bootConf string) ([]byte, error) {
	parts, err := readMBR(miniroot)
	if err != nil {
		return nil, err
	}
	var esp, obsd = -1, -1
	for i, p := range parts {
		switch p.typ {
		case mbrTypeESP:
			esp = i
		case mbrTypeOpenBS:
			obsd = i
		}
	}
	if esp < 0 || obsd < 0 {
		return nil, errors.New("mkdisk: miniroot has no EF or A6 partition")
	}
	aOff := parts[obsd].start
	if uint64(aOff)*sector > uint64(len(miniroot)) ||
		uint64(aOff) < uint64(parts[esp].start)+uint64(parts[esp].size) {
		return nil, errors.New("mkdisk: OpenBSD partition overlaps the ESP or lies past the image")
	}
	if len(kernel) == 0 || len(kernel) > 256<<20 {
		return nil, errors.New("mkdisk: kernel size out of range")
	}
	// Root slice: kernel plus 20 % and 8 MiB for metadata, a whole number
	// of FFS blocks.
	const unit = blockSize / sector
	rootSec := uint32((int64(len(kernel))*12/10 + 8<<20 + sector - 1) / sector)
	rootSec = (rootSec + unit - 1) / unit * unit

	total := aOff + rootSec
	img := make([]byte, int(total)*sector)
	copy(img, miniroot[:int(aOff)*sector])
	binary.LittleEndian.PutUint32(img[446+16*obsd+12:], rootSec)

	root := &memDisk{b: img[int(aOff)*sector:]}
	if err := populate(root, int64(rootSec)*sector, kernel, bootConf); err != nil {
		return nil, err
	}
	// The label lives in the FFS boot area (sector 1 of the slice), which
	// the FFS superblock at 64 KiB leaves alone.
	copy(root.b[sector:], diskLabel(total, aOff, rootSec))
	return img, nil
}

// populate makes the FFS2 file system on root and installs /etc/boot.conf
// and /bsd.
func populate(root *memDisk, size int64, kernel []byte, bootConf string) error {
	var fs *ufs.FS
	steps := []struct {
		name string
		do   func() (err error)
	}{
		{"mkfs", func() (err error) {
			fs, err = ufs.MkfsWith(root, size, ufs.MkfsOptions{
				BlockSize: blockSize, FragmentSize: fragSize, InodeDensity: 8192,
			})
			return err
		}},
		{"mkdir /etc", func() error { return fs.MkDir("/etc", 0o755) }},
		{"write /etc/boot.conf", func() error { return fs.WriteFile("/etc/boot.conf", []byte(bootConf), 0o644) }},
		{"write /bsd", func() error { return fs.WriteFile("/bsd", kernel, 0o755) }},
		{"patch legacy superblock fields", func() error { return patchLegacyGeometry(root.b[sbOffsetUFS2:]) }},
	}
	for _, s := range steps {
		if err := s.do(); err != nil {
			return fmt.Errorf("mkdisk: %s: %w", s.name, err)
		}
	}
	return nil
}

// sbOffsetUFS2 is where OpenBSD libsa (ufs2.c, SBLOCK_UFS2) reads the
// superblock.
const sbOffsetUFS2 = 65536

// patchLegacyGeometry fills the classic struct fs mask/shift fields that
// go-ufs leaves zero (it derives them on the fly) but OpenBSD's boot-time
// libsa uses directly: fs_bmask, fs_fmask, fs_fragshift, fs_qbmask and
// fs_qfmask (sys/ufs/ffs/fs.h). With them zero blkoff() is always 0 and
// every read after the first block returns the wrong bytes.
//
// Only the primary superblock is patched: efiboot's libsa reads nothing else
// (ufs2.c opens SBLOCK_UFS2 only). fsck_ffs (setup.c) recomputes bmask, fmask,
// qbmask and qfmask itself, but never fragshift. Its cmpsb() compares the
// primary with the last alternate superblock; go-ufs v0.5.1 writes no
// alternates, so fsck will report a mismatch whatever this patch does.
func patchLegacyGeometry(sb []byte) error {
	le := binary.LittleEndian
	if len(sb) < 1376 || le.Uint32(sb[1372:]) != fsMagicUFS2 {
		return errors.New("mkdisk: no UFS2 superblock (fs_magic) at 64 KiB")
	}
	bsize := le.Uint32(sb[48:])
	fsize := le.Uint32(sb[52:])
	frag := le.Uint32(sb[56:])
	le.PutUint32(sb[72:], ^(bsize - 1))
	le.PutUint32(sb[76:], ^(fsize - 1))
	shift := uint32(0)
	for f := frag; f > 1; f >>= 1 {
		shift++
	}
	le.PutUint32(sb[96:], shift)
	le.PutUint64(sb[1336:], uint64(bsize-1))
	le.PutUint64(sb[1344:], uint64(fsize-1))
	return nil
}

// fsMagicUFS2 is FS_UFS2_MAGIC (fs.h), stored at fs_magic, offset 1372.
const fsMagicUFS2 = 0x19540119

func run(miniroot, kernel, out, bootConf string) error {
	mr, err := os.ReadFile(miniroot)
	if err != nil {
		return err
	}
	k, err := os.ReadFile(kernel)
	if err != nil {
		return err
	}
	img, err := buildDisk(mr, k, bootConf)
	if err != nil {
		return err
	}
	return os.WriteFile(out, img, 0o644)
}

func main() {
	miniroot := flag.String("miniroot", "", "OpenBSD miniroot*.img (supplies MBR + ESP with BOOTX64.EFI)")
	kernel := flag.String("kernel", "", "kernel to install as /bsd (bsd.rd or bsd)")
	out := flag.String("out", "", "output disk image")
	conf := flag.String("boot-conf", DefaultBootConf, "contents of /etc/boot.conf")
	flag.Parse()
	if *miniroot == "" || *kernel == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*miniroot, *kernel, *out, *conf); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
