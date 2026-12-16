// Copyright 2026 The cloud-boot Authors.
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestAutobootBanner boots the disk built by buildDisk under QEMU + OVMF
// with no keyboard input and asserts, on the serial log, that efiboot reads
// /etc/boot.conf and /bsd from our FFS2 root and that the OpenBSD kernel
// prints its banner and reaches the installer prompt (bsd.rd).
//
// It is skipped unless OPENBSD_AUTOBOOT_OVMF_CODE and
// OPENBSD_AUTOBOOT_OVMF_VARS name the EDK2 firmware (CI sets them). The
// release files are downloaded from the OpenBSD CDN and verified against its
// SHA256 file; OPENBSD_AUTOBOOT_CACHE keeps them between runs.
func TestAutobootBanner(t *testing.T) {
	code, vars := os.Getenv("OPENBSD_AUTOBOOT_OVMF_CODE"), os.Getenv("OPENBSD_AUTOBOOT_OVMF_VARS")
	if code == "" || vars == "" {
		skipOrFail(t, "OPENBSD_AUTOBOOT_OVMF_CODE / _VARS not set")
	}
	qemu, err := exec.LookPath("qemu-system-x86_64")
	if err != nil {
		skipOrFail(t, "qemu-system-x86_64 not installed")
	}
	const ver = "8.0"
	cache := os.Getenv("OPENBSD_AUTOBOOT_CACHE")
	if cache == "" {
		cache = t.TempDir()
	}
	base := "https://cdn.openbsd.org/pub/OpenBSD/" + ver + "/amd64/"
	miniroot := fetchVerified(t, cache, base, "miniroot80.img", pinnedMiniroot80)
	kernel := fetchVerified(t, cache, base, "bsd.rd", pinnedBsdRd80)

	mr, err := os.ReadFile(miniroot)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := os.ReadFile(kernel)
	if err != nil {
		t.Fatal(err)
	}
	img, err := buildDisk(mr, kb, DefaultBootConf)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.img")
	if err := os.WriteFile(disk, img, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := os.ReadFile(vars)
	if err != nil {
		t.Fatal(err)
	}
	vf := filepath.Join(dir, "vars.fd")
	if err := os.WriteFile(vf, v, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, qemu,
		"-machine", "q35", "-cpu", "max", "-m", "1024", "-display", "none", "-no-reboot",
		"-drive", "if=pflash,format=raw,readonly=on,file="+code,
		"-drive", "if=pflash,format=raw,file="+vf,
		"-drive", "file="+disk+",format=raw,if=none,id=d", "-device", "ide-hd,drive=d",
		"-serial", "stdio")
	cmd.Stdin = nil // /dev/null: no keyboard input at boot>
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var (
		mu  sync.Mutex
		log bytes.Buffer
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := bufio.NewReader(out)
		buf := make([]byte, 4096)
		for {
			n, rerr := r.Read(buf)
			mu.Lock()
			log.Write(buf[:n])
			ok := strings.Contains(log.String(), "installation program")
			mu.Unlock()
			if ok || rerr != nil {
				return
			}
		}
	}()
	<-done
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	mu.Lock()
	text := log.String()
	mu.Unlock()
	for _, want := range []string{
		">> OpenBSD/amd64 BOOTX64",
		"booting hd0a:/bsd",
		"OpenBSD " + ver + " (RAMDISK_CD)",
		"root on rd0a",
		"Welcome to the OpenBSD/amd64 " + ver + " installation program",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("serial log lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("serial log:\n%s", text)
	}
}

// SHA-256 of the OpenBSD 8.0 amd64 release files, pinned here (copied from
// the release SHA256 file) so that integrity does not rest on a digest list
// served from the same CDN as the files.
const (
	pinnedMiniroot80 = "fe268f373dacf249b36306096404aa578e0ceb950d08c19c5a1117806997399a"
	pinnedBsdRd80    = "40cddcb7a5f4320588c4ec7f49ae28702e400fe49c8c78d94f40ddf76e1e45ce"
)

// maxDownload bounds one download: the largest pinned file, miniroot80.img,
// is 5832704 bytes.
const maxDownload = 8 << 20

// skipOrFail skips, unless OPENBSD_AUTOBOOT_REQUIRED=1 (set in CI), where a
// missing prerequisite must not let the job pass without booting.
func skipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("OPENBSD_AUTOBOOT_REQUIRED") == "1" {
		t.Fatalf("OPENBSD_AUTOBOOT_REQUIRED=1 but "+format, args...)
	}
	t.Skipf(format, args...)
}

func fetch(t *testing.T, path, url, wantSHA string) []byte {
	t.Helper()
	if wantSHA == "" {
		t.Fatal("fetch: no pinned digest")
	}
	if b, err := os.ReadFile(path); err == nil && sum(b) == wantSHA {
		return b
	}
	resp, err := http.Get(url) //nolint:gosec // fixed CDN URL
	if err != nil {
		skipOrFail(t, "cannot download %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		skipOrFail(t, "download %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > maxDownload {
		t.Fatalf("download %s: more than %d bytes, refusing", url, maxDownload)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func fetchVerified(t *testing.T, dir, base, name, want string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	b := fetch(t, p, base+name, want)
	if got := sum(b); got != want {
		t.Fatalf("%s: SHA-256 %s, release says %s", name, got, want)
	}
	return p
}
