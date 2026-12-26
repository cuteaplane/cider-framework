// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPreflightArm64eSession(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, "source")
	sess := filepath.Join(base, "cider-test")
	target := filepath.Join(sess, "root")
	for _, dir := range []string{source, sess, target} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{source, target} {
		writeTestSystemVersion(t, dir, nil)
		writeTestDyldFile(t, dir, testMacho64Slice(machCPUTypeArm64, machCPUSubtypeArm64E))
		writeSharedCacheFamily(t, dir, "arm64e", nil)
	}
	if err := PreflightArm64eSession(source, sess, testProductBuild); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(sess, guestMaterialFile)); !os.IsNotExist(err) {
		t.Fatalf("read-only preflight wrote a session descriptor: %v", err)
	}
	if err := PrepareArm64eSession(source, sess, testProductBuild); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(sess, guestMaterialFile)
	expected := "version=1\narch=arm64e\nbuild=" + testProductBuild + "\ndyld_subtype=2\ncache_uuid="
	uuid := testUUID("main:arm64e")
	versionData, err := os.ReadFile(filepath.Join(target, intelSystemVersionRel))
	if err != nil {
		t.Fatal(err)
	}
	expected += strings.ToUpper(formatUUID(uuid[:])) + fmt.Sprintf("\nversion_sha256=%x\n", sha256.Sum256(versionData))
	if data, err := os.ReadFile(record); err != nil || string(data) != expected {
		t.Fatalf("guest.materials data=%q err=%v", data, err)
	}
	if err := PrepareArm64eSession(source, sess, testProductBuild); err != nil {
		t.Fatalf("idempotent prepare: %v", err)
	}
	if err := PrepareIntelSessionWithOptions(source, sess, testProductBuild, PrepareSessionOptions{}); err == nil || !strings.Contains(err.Error(), "guest.materials") {
		t.Fatalf("translated descriptor did not prevent Intel prepare: %v", err)
	}
	lock, err := os.Open(filepath.Join(sess, ".session.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := PrepareArm64eSession(source, sess, testProductBuild); err == nil {
		t.Fatal("active session accepted material preparation")
	}
	lock.Close()
	if err := os.WriteFile(record, []byte("invalid typed record"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareArm64eSession(source, sess, testProductBuild); err == nil {
		t.Fatal("invalid existing descriptor was replaced")
	}
	if err := os.WriteFile(record, []byte(expected), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(target, ciderPreparedMarker)); !os.IsNotExist(err) {
		t.Fatalf("CLI preflight wrote a desktop marker: %v", err)
	}
	intelMarker := filepath.Join(target, ciderPreparedMarker)
	if err := os.WriteFile(intelMarker, []byte("synthetic Intel marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareArm64eSession(source, sess, testProductBuild); err == nil || !strings.Contains(err.Error(), "Intel desktop") {
		t.Fatalf("accepted existing Intel desktop preparation: %v", err)
	}
	if err := os.Remove(intelMarker); err != nil {
		t.Fatal(err)
	}

	if err := PreflightArm64eSession(source, sess, "different-build"); err == nil {
		t.Fatal("mismatched build accepted")
	}
	versionPath := filepath.Join(target, intelSystemVersionRel)
	// A changed plist byte stream with the same build string is still not the
	// verified source. This also guards the descriptor's runtime digest.
	if err := os.WriteFile(versionPath, append(append([]byte{}, versionData...), '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := PreflightArm64eSession(source, sess, testProductBuild); err == nil || !strings.Contains(err.Error(), "SystemVersion.plist") {
		t.Fatalf("version content differs but preflight passed: %v", err)
	}
	if err := os.WriteFile(versionPath, versionData, 0o644); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(target, intelSharedCacheDirRel, "dyld_shared_cache_arm64e")
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	raw[dyldHeaderOffsetUUID] ^= 0xff
	if err := os.WriteFile(cache, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := PreflightArm64eSession(source, sess, testProductBuild); err == nil || !strings.Contains(err.Error(), "UUID") {
		t.Fatalf("mixed source/session cache not rejected: %v", err)
	}
	raw[dyldHeaderOffsetUUID] ^= 0xff
	if err := os.WriteFile(cache, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	writeTestDyldFile(t, target, testMacho64Slice(machCPUTypeX86_64, 3))
	if err := PreflightArm64eSession(source, sess, testProductBuild); err == nil || !strings.Contains(err.Error(), "ARM64") {
		t.Fatalf("Intel-only dyld not rejected: %v", err)
	}
	dyld := filepath.Join(target, filepath.FromSlash(intelDyldRel))
	if err := os.Remove(dyld); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(source, intelDyldRel), dyld); err != nil {
		t.Fatal(err)
	}
	if err := PreflightArm64eSession(source, sess, testProductBuild); err == nil {
		t.Fatal("external target symlink accepted")
	}
	if err := prepareSessionCmd([]string{"-arch", "arm64e", "-root", source, "-session-dir", sess, "-platform-replace"}); err == nil || !strings.Contains(err.Error(), "does not support") {
		t.Fatalf("accepted Intel preparation options: %v", err)
	}
}
