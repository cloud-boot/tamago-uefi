// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause
//
// Assertion tests for the refusals of sfs_publish_handlers.go that a
// mutation sweep found unguarded: each test drives the handler into the
// refusal and asserts the status the UEFI spec prescribes, so a deleted
// guard changes an observable result instead of (at best) crashing.

package uefiboard

import (
	"errors"
	"runtime/debug"
	"testing"
	"unsafe"

	filesystem "github.com/go-filesystems/interface"
)

// sfsNoFault runs f with fault-to-panic turned on and reports a panic as
// a test failure, so a guard whose absence dereferences nil is caught by
// an assertion rather than by the test binary crashing.
func sfsNoFault(t *testing.T, name string, f func()) {
	t.Helper()
	old := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(old)
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked instead of returning a status: %v", name, r)
		}
	}()
	f()
}

// errFS wraps fakeFS and fails the operations a test asks it to.
type errFS struct {
	*fakeFS
	failList bool
	failRead bool
}

func (e *errFS) ListDir(path string) ([]filesystem.DirEntry, error) {
	if e.failList {
		return nil, errors.New("list: injected failure")
	}
	return e.fakeFS.ListDir(path)
}

func (e *errFS) ReadFile(path string) ([]byte, error) {
	if e.failRead {
		return nil, errors.New("read: injected failure")
	}
	return e.fakeFS.ReadFile(path)
}

// sfsTestOpen opens path read-only under rootThis and returns the handle.
func sfsTestOpen(t *testing.T, rootThis uintptr, path string) uintptr {
	t.Helper()
	name := encodeUCS2(path)
	var fh uintptr
	if rc := sfsFileOpenGo(rootThis, addr(pin(&fh)),
		addr(pin(&name[0])), uintptr(sfsFileModeRead), 0); rc != sfsEFISuccess {
		t.Fatalf("Open(%q) = 0x%x", path, rc)
	}
	return fh
}

// sfsTestOrphan registers a handle whose owner is not a published SFS.
func sfsTestOrphan(t *testing.T, path string, isDir bool) uintptr {
	t.Helper()
	proto := &EFIFileProtocolPublished{Revision: sfsFilePublishedRevision}
	slot, ok := sfsAllocFileHandle()
	if !ok {
		t.Fatal("sfsFileHandleRegistry full")
	}
	sfsFileHandleRegistry[slot] = sfsFileHandleEntry{
		proto:          uintptr(unsafe.Pointer(proto)),
		owner:          0xBAD0,
		path:           path,
		isDir:          isDir,
		protoKeepAlive: proto,
	}
	t.Cleanup(func() { sfsFileHandleRegistry[slot] = sfsFileHandleEntry{} })
	return uintptr(unsafe.Pointer(proto))
}

// sfsMutantFS is /boot/{a.txt,sub/} plus an empty /empty.
func sfsMutantFS() *fakeFS {
	fs := newFakeFS()
	fs.addDir("/")
	fs.addDir("/boot")
	fs.addFile("/boot/a.txt", []byte("abcde"))
	fs.addDir("/boot/sub")
	fs.addDir("/empty")
	return fs
}

func TestSFSWriteUCS2_Bounds(t *testing.T) {
	sfsNoFault(t, "sfsWriteUCS2", func() {
		// Exactly one char fits, the NUL does not.
		dst := []byte{0xAA, 0xAA}
		if n := sfsWriteUCS2("a", dst); n != 2 || dst[0] != 'a' || dst[1] != 0 {
			t.Errorf("exact fit: n=%d dst=%v, want 2 [a 0]", n, dst)
		}
		// Two chars into 4 bytes: both chars, no NUL.
		dst = []byte{0xAA, 0xAA, 0xAA, 0xAA}
		if n := sfsWriteUCS2("ab", dst); n != 4 || dst[2] != 'b' || dst[3] != 0 {
			t.Errorf("no room for NUL: n=%d dst=%v", n, dst)
		}
		// Three chars into 4 bytes: truncated after two.
		dst = []byte{0xAA, 0xAA, 0xAA, 0xAA}
		if n := sfsWriteUCS2("abc", dst); n != 4 || dst[0] != 'a' || dst[2] != 'b' {
			t.Errorf("truncation: n=%d dst=%v, want 4 chars a,b", n, dst)
		}
		// An odd trailing byte is never written.
		dst = []byte{0xAA, 0xAA, 0xAA}
		if n := sfsWriteUCS2("ab", dst); n != 2 || dst[2] != 0xAA {
			t.Errorf("odd buffer: n=%d dst=%v, want 2 and last byte untouched", n, dst)
		}
		// Room for chars and NUL.
		dst = []byte{0xAA, 0xAA, 0xAA, 0xAA}
		if n := sfsWriteUCS2("a", dst); n != 4 || dst[2] != 0 || dst[3] != 0 {
			t.Errorf("NUL terminated: n=%d dst=%v, want 4 and NUL", n, dst)
		}
		// Non-BMP rune folds to '?'.
		dst = make([]byte, 4)
		if n := sfsWriteUCS2("\U0001F600", dst); n != 4 || dst[0] != '?' || dst[1] != 0 {
			t.Errorf("non-BMP: n=%d dst=%v, want '?'", n, dst)
		}
	})
}

func TestSFSJoinPath_Root(t *testing.T) {
	for _, c := range []struct{ cur, name, want string }{
		{"/", "", "/"},
		{"/a/b", "..\\..", "/"},
		{"/a", "\\", "/"},
		{"/", "..", "/"},
		{"/a", "b", "/a/b"},
	} {
		if got := sfsJoinPath(c.cur, c.name); got != c.want {
			t.Errorf("sfsJoinPath(%q,%q) = %q, want %q", c.cur, c.name, got, c.want)
		}
	}
}

func TestSFSBaseName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"/boot/a.txt", "a.txt"},
		{"/a", "a"},
		{"a/b", "b"},
		{"x", "x"},
		{"/", ""},
		{"", ""},
	} {
		if got := sfsBaseName(c.in); got != c.want {
			t.Errorf("sfsBaseName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSFSReadUCS2_NullIsEmpty(t *testing.T) {
	sfsNoFault(t, "sfsReadUCS2(0)", func() {
		if got := sfsReadUCS2(0); got != "" {
			t.Errorf("sfsReadUCS2(0) = %q, want empty", got)
		}
	})
}

func TestSFSWriteFileInfo_ShortBufferUntouched(t *testing.T) {
	sfsNoFault(t, "sfsWriteFileInfo", func() {
		total := sfsFileInfoSizeForName("ab")
		for _, n := range []uint64{0, 79, total - 1} {
			dst := make([]byte, n)
			for i := range dst {
				dst[i] = 0xAA
			}
			got, ok := sfsWriteFileInfo(dst, "ab", 7, 1)
			if ok || got != total {
				t.Errorf("len %d: got (%d,%v), want (%d,false)", n, got, ok, total)
			}
			for i, b := range dst {
				if b != 0xAA {
					t.Errorf("len %d: byte %d written to a refused buffer", n, i)
					break
				}
			}
		}
		exact := make([]byte, total)
		if got, ok := sfsWriteFileInfo(exact, "ab", 7, 1); !ok || got != total {
			t.Errorf("exact fit: got (%d,%v), want (%d,true)", got, ok, total)
		}
	})
}

func TestSFSOpenVolume_NullOut(t *testing.T) {
	fs := newFakeFS()
	fs.addDir("/")
	sfsThis, _ := installSFSTestEntry(t, fs)
	sfsNoFault(t, "OpenVolume(NULL)", func() {
		if got := sfsOpenVolumeGo(sfsThis, 0); got != sfsEFIInvalidParameter {
			t.Errorf("OpenVolume(NULL out) = 0x%x, want INVALID_PARAMETER", got)
		}
	})
}

func TestSFSFileOpen_Refusals(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	name := encodeUCS2("/boot/a.txt")
	var fh uintptr
	read := uintptr(sfsFileModeRead)

	sfsNoFault(t, "Open(unknown parent)", func() {
		if rc := sfsFileOpenGo(0xDEAD, addr(pin(&fh)), addr(pin(&name[0])), read, 0); rc != sfsEFINotFound {
			t.Errorf("Open(unknown parent) = 0x%x, want NOT_FOUND", rc)
		}
	})
	orphan := sfsTestOrphan(t, "/", true)
	sfsNoFault(t, "Open(orphan parent)", func() {
		if rc := sfsFileOpenGo(orphan, addr(pin(&fh)), addr(pin(&name[0])), read, 0); rc != sfsEFINotFound {
			t.Errorf("Open(orphan parent) = 0x%x, want NOT_FOUND", rc)
		}
	})
	sfsNoFault(t, "Open(NULL out)", func() {
		if rc := sfsFileOpenGo(rootThis, 0, addr(pin(&name[0])), read, 0); rc != sfsEFIInvalidParameter {
			t.Errorf("Open(NULL out) = 0x%x, want INVALID_PARAMETER", rc)
		}
	})
	if rc := sfsFileOpenGo(rootThis, addr(pin(&fh)), addr(pin(&name[0])), 0, 0); rc != sfsEFIInvalidParameter {
		t.Errorf("Open(no READ bit) = 0x%x, want INVALID_PARAMETER", rc)
	}
	if rc := sfsFileOpenGo(rootThis, addr(pin(&fh)), 0, read, 0); rc != sfsEFIInvalidParameter {
		t.Errorf("Open(NULL name) = 0x%x, want INVALID_PARAMETER", rc)
	}
	empty := encodeUCS2("")
	if rc := sfsFileOpenGo(rootThis, addr(pin(&fh)), addr(pin(&empty[0])), read, 0); rc != sfsEFIInvalidParameter {
		t.Errorf("Open(empty name) = 0x%x, want INVALID_PARAMETER", rc)
	}
	missing := encodeUCS2("/boot/missing")
	sfsNoFault(t, "Open(missing)", func() {
		if rc := sfsFileOpenGo(rootThis, addr(pin(&fh)), addr(pin(&missing[0])), read, 0); rc != sfsEFINotFound {
			t.Errorf("Open(missing) = 0x%x, want NOT_FOUND", rc)
		}
	})
	if fh != 0 {
		t.Errorf("a refused Open wrote a handle 0x%x", fh)
	}
}

func TestSFSFileOpen_OutOfResources(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	saved := sfsFileHandleRegistry
	t.Cleanup(func() { sfsFileHandleRegistry = saved })
	for i := range sfsFileHandleRegistry {
		if sfsFileHandleRegistry[i].proto == 0 {
			sfsFileHandleRegistry[i].proto = 0x1000 + uintptr(i)
		}
	}
	name := encodeUCS2("/boot/a.txt")
	var fh uintptr
	sfsNoFault(t, "Open(full registry)", func() {
		rc := sfsFileOpenGo(rootThis, addr(pin(&fh)), addr(pin(&name[0])), uintptr(sfsFileModeRead), 0)
		if rc != sfsEFIOutOfResources {
			t.Errorf("Open with a full registry = 0x%x, want OUT_OF_RESOURCES", rc)
		}
	})
	if fh != 0 {
		t.Errorf("Open reported a handle 0x%x though none was allocated", fh)
	}
}

func TestSFSFileClose_Semantics(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	sfsNoFault(t, "Close(unknown)", func() {
		if rc := sfsFileCloseGo(0xDEAD); rc != sfsEFISuccess {
			t.Errorf("Close(unknown) = 0x%x, want SUCCESS", rc)
		}
	})
	if rc := sfsFileCloseGo(rootThis); rc != sfsEFISuccess {
		t.Errorf("Close(root) = 0x%x, want SUCCESS", rc)
	}
	if _, _, ok := sfsFileHandleLookup(rootThis); !ok {
		t.Error("Close(root) released the volume root handle")
	}
	fh := sfsTestOpen(t, rootThis, "/boot/a.txt")
	if rc := sfsFileCloseGo(fh); rc != sfsEFISuccess {
		t.Errorf("Close(file) = 0x%x, want SUCCESS", rc)
	}
	if _, _, ok := sfsFileHandleLookup(fh); ok {
		t.Error("Close(file) left the handle registered")
	}
}

func TestSFSFileDelete_Semantics(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	if rc := sfsFileDeleteGo(0xDEAD); rc != sfsEFINotFound {
		t.Errorf("Delete(unknown) = 0x%x, want NOT_FOUND", rc)
	}
	fh := sfsTestOpen(t, rootThis, "/boot/a.txt")
	if rc := sfsFileDeleteGo(fh); rc != sfsEFIWarnDeleteFailure {
		t.Errorf("Delete(file) = 0x%x, want WARN_DELETE_FAILURE", rc)
	}
	if _, _, ok := sfsFileHandleLookup(fh); ok {
		t.Error("Delete(file) left the handle registered; the spec closes it")
	}
}

func TestSFSFileRead_Refusals(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	fh := sfsTestOpen(t, rootThis, "/boot/a.txt")
	buf := make([]byte, 16)
	sz := uint64(len(buf))

	sfsNoFault(t, "Read(unknown)", func() {
		if rc := sfsFileReadGo(0xDEAD, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFINotFound {
			t.Errorf("Read(unknown) = 0x%x, want NOT_FOUND", rc)
		}
	})
	sfsNoFault(t, "Read(NULL size)", func() {
		if rc := sfsFileReadGo(fh, 0, addr(pin(&buf[0]))); rc != sfsEFIInvalidParameter {
			t.Errorf("Read(NULL size) = 0x%x, want INVALID_PARAMETER", rc)
		}
	})
	orphan := sfsTestOrphan(t, "/boot/a.txt", false)
	sfsNoFault(t, "Read(orphan)", func() {
		if rc := sfsFileReadGo(orphan, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFINotFound {
			t.Errorf("Read(orphan) = 0x%x, want NOT_FOUND", rc)
		}
	})
	// Data wanted but no buffer.
	sfsNoFault(t, "Read(NULL buffer)", func() {
		if rc := sfsFileReadGo(fh, addr(pin(&sz)), 0); rc != sfsEFIInvalidParameter {
			t.Errorf("Read(NULL buffer) = 0x%x, want INVALID_PARAMETER", rc)
		}
	})
	// Position the handle at EOF: a zero-byte read needs no buffer.
	if rc := sfsFileSetPositionGo(fh, uintptr(sfsPositionEnd)); rc != sfsEFISuccess {
		t.Fatalf("SetPosition(EOF) = 0x%x", rc)
	}
	sz = 16
	sfsNoFault(t, "Read(EOF, NULL buffer)", func() {
		if rc := sfsFileReadGo(fh, addr(pin(&sz)), 0); rc != sfsEFISuccess || sz != 0 {
			t.Errorf("Read(EOF, NULL buffer) = 0x%x size=%d, want SUCCESS size=0", rc, sz)
		}
	})
}

func TestSFSFileRead_FileLoadFailureSticks(t *testing.T) {
	efs := &errFS{fakeFS: sfsMutantFS(), failRead: true}
	_, rootThis := installSFSTestEntry(t, efs)
	fh := sfsTestOpen(t, rootThis, "/boot/a.txt")
	buf := make([]byte, 8)
	for i := 1; i <= 2; i++ {
		sz := uint64(len(buf))
		if rc := sfsFileReadGo(fh, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFIDeviceError {
			t.Errorf("read #%d after a failed load = 0x%x, want DEVICE_ERROR", i, rc)
		}
	}
}

func TestSFSFileRead_DirectoryCases(t *testing.T) {
	efs := &errFS{fakeFS: sfsMutantFS()}
	_, rootThis := installSFSTestEntry(t, efs)

	// Listing failure -> DEVICE_ERROR.
	efs.failList = true
	bad := sfsTestOpen(t, rootThis, "/boot")
	buf := make([]byte, 512)
	sz := uint64(len(buf))
	if rc := sfsFileReadGo(bad, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFIDeviceError {
		t.Errorf("Read(dir, ListDir fails) = 0x%x, want DEVICE_ERROR", rc)
	}
	efs.failList = false

	// Empty directory: end of iteration straight away.
	empty := sfsTestOpen(t, rootThis, "/empty")
	sfsNoFault(t, "Read(empty dir)", func() {
		sz = uint64(len(buf))
		if rc := sfsFileReadGo(empty, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFISuccess || sz != 0 {
			t.Errorf("Read(empty dir) = 0x%x size=%d, want SUCCESS size=0", rc, sz)
		}
	})

	dir := sfsTestOpen(t, rootThis, "/boot")
	// Too small a buffer: BUFFER_TOO_SMALL, required size reported, entry kept.
	small := make([]byte, 10)
	sz = uint64(len(small))
	if rc := sfsFileReadGo(dir, addr(pin(&sz)), addr(pin(&small[0]))); rc != sfsEFIBufferTooSmall {
		t.Fatalf("Read(dir, 10-byte buffer) = 0x%x, want BUFFER_TOO_SMALL", rc)
	}
	first := sfsFileInfoSizeForName("a.txt")
	if sz != first {
		t.Errorf("required size = %d, want %d", sz, first)
	}
	for i, b := range small {
		if b != 0 {
			t.Errorf("byte %d of a refused buffer was written", i)
			break
		}
	}
	// No buffer although the size is sufficient.
	sz = uint64(len(buf))
	sfsNoFault(t, "Read(dir, NULL buffer)", func() {
		if rc := sfsFileReadGo(dir, addr(pin(&sz)), 0); rc != sfsEFIInvalidParameter {
			t.Errorf("Read(dir, NULL buffer) = 0x%x, want INVALID_PARAMETER", rc)
		}
	})
	// The refused calls must not have consumed the entry.
	sz = uint64(len(buf))
	if rc := sfsFileReadGo(dir, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFISuccess {
		t.Fatalf("Read(dir) = 0x%x", rc)
	}
	if sz != first || readU64(buf, 0) != first {
		t.Errorf("first entry: size=%d Size field=%d, want %d", sz, readU64(buf, 0), first)
	}
	if got := readU64(buf, 72); got != sfsFileAttrReadOnly {
		t.Errorf("a.txt attribute = 0x%x, want READ_ONLY", got)
	}
	if got := readU64(buf, 8); got != 5 {
		t.Errorf("a.txt FileSize = %d, want 5", got)
	}
	// Second entry is the sub directory.
	if got := readNextDirent(t, dir); got != "sub" {
		t.Errorf("second entry = %q, want sub", got)
	}
}

func TestSFSFileRead_DirectoryAttributes(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	dir := sfsTestOpen(t, rootThis, "/boot")
	buf := make([]byte, 512)
	sz := uint64(len(buf))
	sfsFileReadGo(dir, addr(pin(&sz)), addr(pin(&buf[0]))) // a.txt
	sz = uint64(len(buf))
	if rc := sfsFileReadGo(dir, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFISuccess {
		t.Fatalf("Read(dir) = 0x%x", rc)
	}
	if got := readU64(buf, 72); got != sfsFileAttrReadOnly|sfsFileAttrDirectory {
		t.Errorf("sub attribute = 0x%x, want READ_ONLY|DIRECTORY", got)
	}
}

func TestSFSFileWrite_Unknown(t *testing.T) {
	var sz uint64 = 1
	buf := []byte{0}
	if rc := sfsFileWriteGo(0xDEAD, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFINotFound {
		t.Errorf("Write(unknown) = 0x%x, want NOT_FOUND", rc)
	}
}

func TestSFSFilePosition_Refusals(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	var pos uint64
	sfsNoFault(t, "GetPosition(unknown)", func() {
		if rc := sfsFileGetPositionGo(0xDEAD, addr(pin(&pos))); rc != sfsEFINotFound {
			t.Errorf("GetPosition(unknown) = 0x%x, want NOT_FOUND", rc)
		}
	})
	dir := sfsTestOpen(t, rootThis, "/boot")
	if rc := sfsFileGetPositionGo(dir, addr(pin(&pos))); rc != sfsEFIUnsupported {
		t.Errorf("GetPosition(dir) = 0x%x, want UNSUPPORTED", rc)
	}
	fh := sfsTestOpen(t, rootThis, "/boot/a.txt")
	sfsNoFault(t, "GetPosition(NULL)", func() {
		if rc := sfsFileGetPositionGo(fh, 0); rc != sfsEFIInvalidParameter {
			t.Errorf("GetPosition(NULL out) = 0x%x, want INVALID_PARAMETER", rc)
		}
	})
	sfsNoFault(t, "SetPosition(unknown)", func() {
		if rc := sfsFileSetPositionGo(0xDEAD, 1); rc != sfsEFINotFound {
			t.Errorf("SetPosition(unknown) = 0x%x, want NOT_FOUND", rc)
		}
	})
	orphan := sfsTestOrphan(t, "/boot/a.txt", false)
	sfsNoFault(t, "SetPosition(orphan)", func() {
		if rc := sfsFileSetPositionGo(orphan, 1); rc != sfsEFINotFound {
			t.Errorf("SetPosition(orphan) = 0x%x, want NOT_FOUND", rc)
		}
	})
}

func TestSFSFileSetPosition_Directory(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	dir := sfsTestOpen(t, rootThis, "/boot")
	if got := readNextDirent(t, dir); got != "a.txt" {
		t.Fatalf("first entry = %q, want a.txt", got)
	}
	if rc := sfsFileSetPositionGo(dir, 5); rc != sfsEFIUnsupported {
		t.Errorf("SetPosition(dir, 5) = 0x%x, want UNSUPPORTED", rc)
	}
	// The refused call must not have rewound the iteration.
	if got := readNextDirent(t, dir); got != "sub" {
		t.Errorf("after a refused SetPosition the next entry = %q, want sub", got)
	}
	if rc := sfsFileSetPositionGo(dir, 0); rc != sfsEFISuccess {
		t.Errorf("SetPosition(dir, 0) = 0x%x, want SUCCESS", rc)
	}
	if got := readNextDirent(t, dir); got != "a.txt" {
		t.Errorf("after rewind the next entry = %q, want a.txt", got)
	}
}

func TestSFSFileSetPosition_EOFLoadFailureSticks(t *testing.T) {
	efs := &errFS{fakeFS: sfsMutantFS(), failRead: true}
	_, rootThis := installSFSTestEntry(t, efs)
	fh := sfsTestOpen(t, rootThis, "/boot/a.txt")
	for i := 1; i <= 2; i++ {
		if rc := sfsFileSetPositionGo(fh, uintptr(sfsPositionEnd)); rc != sfsEFIDeviceError {
			t.Errorf("SetPosition(EOF) #%d after a failed load = 0x%x, want DEVICE_ERROR", i, rc)
		}
	}
	var pos uint64 = 99
	sfsFileGetPositionGo(fh, addr(pin(&pos)))
	if pos != 0 {
		t.Errorf("position after failed EOF seek = %d, want 0", pos)
	}
}

func TestSFSFileGetInfo_Refusals(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	fh := sfsTestOpen(t, rootThis, "/boot/a.txt")
	g := EFIFileInfoGUID
	buf := make([]byte, 256)
	sz := uint64(len(buf))

	sfsNoFault(t, "GetInfo(unknown)", func() {
		if rc := sfsFileGetInfoGo(0xDEAD, addr(pin(&g)), addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFINotFound {
			t.Errorf("GetInfo(unknown) = 0x%x, want NOT_FOUND", rc)
		}
	})
	sfsNoFault(t, "GetInfo(NULL guid)", func() {
		if rc := sfsFileGetInfoGo(fh, 0, addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFIInvalidParameter {
			t.Errorf("GetInfo(NULL guid) = 0x%x, want INVALID_PARAMETER", rc)
		}
	})
	sfsNoFault(t, "GetInfo(NULL size)", func() {
		if rc := sfsFileGetInfoGo(fh, addr(pin(&g)), 0, addr(pin(&buf[0]))); rc != sfsEFIInvalidParameter {
			t.Errorf("GetInfo(NULL size) = 0x%x, want INVALID_PARAMETER", rc)
		}
	})
	orphan := sfsTestOrphan(t, "/boot/a.txt", false)
	sfsNoFault(t, "GetInfo(orphan)", func() {
		if rc := sfsFileGetInfoGo(orphan, addr(pin(&g)), addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFINotFound {
			t.Errorf("GetInfo(orphan) = 0x%x, want NOT_FOUND", rc)
		}
	})
	sfsNoFault(t, "GetInfo(NULL buffer)", func() {
		sz = uint64(len(buf))
		if rc := sfsFileGetInfoGo(fh, addr(pin(&g)), addr(pin(&sz)), 0); rc != sfsEFIInvalidParameter {
			t.Errorf("GetInfo(NULL buffer) = 0x%x, want INVALID_PARAMETER", rc)
		}
	})
}

func TestSFSFileGetInfo_NameAndAttributes(t *testing.T) {
	fs := sfsMutantFS()
	_, rootThis := installSFSTestEntry(t, fs)
	g := EFIFileInfoGUID
	decode := func(fh uintptr) (name string, size, attr uint64) {
		buf := make([]byte, 256)
		sz := uint64(len(buf))
		if rc := sfsFileGetInfoGo(fh, addr(pin(&g)), addr(pin(&sz)), addr(pin(&buf[0]))); rc != sfsEFISuccess {
			t.Fatalf("GetInfo = 0x%x", rc)
		}
		var n []byte
		for i := 80; i+1 < int(sz); i += 2 {
			w := uint16(buf[i]) | uint16(buf[i+1])<<8
			if w == 0 {
				break
			}
			n = append(n, byte(w))
		}
		return string(n), readU64(buf, 8), readU64(buf, 72)
	}
	if n, s, a := decode(sfsTestOpen(t, rootThis, "/boot/a.txt")); n != "a.txt" || s != 5 || a != sfsFileAttrReadOnly {
		t.Errorf("file info = (%q,%d,0x%x), want (a.txt,5,READ_ONLY)", n, s, a)
	}
	if n, _, a := decode(sfsTestOpen(t, rootThis, "/boot/sub")); n != "sub" || a != sfsFileAttrReadOnly|sfsFileAttrDirectory {
		t.Errorf("dir info = (%q,0x%x), want (sub,READ_ONLY|DIRECTORY)", n, a)
	}
	if n, _, a := decode(rootThis); n != "" || a != sfsFileAttrReadOnly|sfsFileAttrDirectory {
		t.Errorf("root info = (%q,0x%x), want (\"\",READ_ONLY|DIRECTORY)", n, a)
	}
}

func TestSFSFileSetInfoFlush_Unknown(t *testing.T) {
	g := EFIFileInfoGUID
	sfsNoFault(t, "SetInfo/Flush(unknown)", func() {
		if rc := sfsFileSetInfoGo(0xDEAD, addr(pin(&g)), 0, 0); rc != sfsEFINotFound {
			t.Errorf("SetInfo(unknown) = 0x%x, want NOT_FOUND", rc)
		}
		if rc := sfsFileFlushGo(0xDEAD); rc != sfsEFINotFound {
			t.Errorf("Flush(unknown) = 0x%x, want NOT_FOUND", rc)
		}
	})
}
