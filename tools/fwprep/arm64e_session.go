// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/blacktop/go-plist"
)

// PreflightArm64eSession checks an already-created private session root and
// the source's build identity. This is a read-only CLI material preflight,
// NOT Intel platform preparation, cache transformation, or desktop readiness.
func PreflightArm64eSession(sourceRoot, sessionDir, expectBuild string) error {
	_, err := arm64eSessionDescriptor(sourceRoot, sessionDir, expectBuild)
	return err
}

// Version 1 is a strict, bounded text record recognized by the shared host
// runner. No pathnames or host authority are stored in it.
const guestMaterialFile = "guest.materials"

func arm64eSessionDescriptor(sourceRoot, sessionDir, expectBuild string) ([]byte, error) {
	if sourceRoot == "" || sessionDir == "" {
		return nil, fmt.Errorf("ARM64e preflight: -root and -session-dir are required")
	}
	src, err := filepath.Abs(sourceRoot)
	if err != nil {
		return nil, err
	}
	src, err = filepath.EvalSymlinks(src)
	if err != nil {
		return nil, err
	}
	_, target, err := checkedArm64eSessionDir(sessionDir, src)
	if err != nil {
		return nil, err
	}
	source, err := os.OpenRoot(src)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	session, err := os.OpenRoot(target)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	sourceVersion, err := arm64eBuild(source)
	if err != nil {
		return nil, fmt.Errorf("source build: %w", err)
	}
	build := sourceVersion.build
	if expectBuild != "" && expectBuild != build {
		return nil, fmt.Errorf("source build %q != expected %q", build, expectBuild)
	}
	staged, err := arm64eBuild(session)
	if err != nil {
		return nil, fmt.Errorf("session build: %w", err)
	}
	if staged.build != build {
		return nil, fmt.Errorf("session build %q != source build %q", staged.build, build)
	}
	if staged.digest != sourceVersion.digest {
		return nil, fmt.Errorf("session SystemVersion.plist differs from the source")
	}
	sourceInfo, err := arm64eCLIHeaders(source)
	if err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	sessionInfo, err := arm64eCLIHeaders(session)
	if err != nil {
		return nil, fmt.Errorf("session: %w", err)
	}
	if sourceInfo != sessionInfo {
		return nil, fmt.Errorf("ARM64e session dyld architecture/cache UUID differs from the source")
	}
	if len(build) > 64 || strings.IndexFunc(build, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
			c >= 'A' && c <= 'Z' || c == '.' || c == '_' || c == '-')
	}) != -1 {
		return nil, fmt.Errorf("invalid ProductBuildVersion in ARM64e material descriptor")
	}
	return []byte(fmt.Sprintf("version=1\narch=arm64e\nbuild=%s\ndyld_subtype=%d\ncache_uuid=%s\nversion_sha256=%x\n",
		build, sourceInfo.subtype, strings.ToUpper(formatUUID(sourceInfo.cacheUUID[:])), staged.digest)), nil
}

// PrepareArm64eSession writes only the private session's descriptor, after
// read-only validation under the same exclusive lock used by the runner.
// Existing matching records are idempotent. A conflicting record requires a
// fresh session; an ARM descriptor can never silently be replaced by Intel.
func PrepareArm64eSession(sourceRoot, sessionDir, expectBuild string) error {
	if sourceRoot == "" || sessionDir == "" {
		return fmt.Errorf("ARM64e prepare-session: -root and -session-dir are required")
	}
	src, err := filepath.Abs(sourceRoot)
	if err != nil {
		return err
	}
	src, err = filepath.EvalSymlinks(src)
	if err != nil {
		return err
	}
	private, _, err := checkedArm64eSessionDir(sessionDir, src)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(private)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := root.OpenFile(".session.lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := arm64ePrivateRegular(lock); err != nil {
		return err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("cannot lock private ARM64e session: %w", err)
	}
	data, err := arm64eSessionDescriptor(src, private, expectBuild)
	if err != nil {
		return err
	}

	existing, err := root.OpenFile(guestMaterialFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer existing.Close()
		if err := arm64ePrivateRegular(existing); err != nil {
			return err
		}
		old, err := io.ReadAll(io.LimitReader(existing, 257))
		if err != nil {
			return err
		}
		if !bytes.Equal(old, data) {
			return fmt.Errorf("existing guest.materials conflicts with verified source/session material; use a fresh session")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}

	tmp := ".guest.materials-" + rand.Text()
	file, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if n, err := file.Write(data); err != nil || n != len(data) {
		file.Close()
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return root.Rename(tmp, guestMaterialFile)
}

// Keep ARM preparation aligned with the runtime's existing private session
// directory contract. A recognized directory is not enough if its ownership,
// mode, naming or relationship to the read-only source is incompatible.
func checkedArm64eSessionDir(sessionDir, src string) (string, string, error) {
	private, target, err := validatePrepareSessionDir(sessionDir, src)
	if err != nil {
		return "", "", err
	}
	name := filepath.Base(private)
	if !strings.HasPrefix(name, "cider-") || name == "cider-" || withinIntelPath(private, src) {
		return "", "", fmt.Errorf("not a separate private cider session directory")
	}
	st, err := os.Lstat(private)
	if err != nil {
		return "", "", err
	}
	if st.Mode().Perm() != 0700 {
		return "", "", fmt.Errorf("private ARM64e session mode must be 0700")
	}
	st, err = os.Lstat(target)
	if err != nil {
		return "", "", err
	}
	if st.Mode().Perm()&0022 != 0 {
		return "", "", fmt.Errorf("ARM64e session root is writable by other users")
	}
	if err := intelCheckOwner(st); err != nil {
		return "", "", err
	}
	if _, err := os.Lstat(filepath.Join(target, ciderPreparedMarker)); err == nil {
		return "", "", fmt.Errorf("Intel desktop prepared marker is not compatible with ARM64e; use a fresh session")
	} else if !os.IsNotExist(err) {
		return "", "", err
	}
	return private, target, nil
}

func arm64ePrivateRegular(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 ||
		sys.Uid != uint32(os.Geteuid()) || sys.Nlink != 1 {
		return fmt.Errorf("unsafe private ARM64e session record")
	}
	return nil
}

// File lookups never leave the supplied root: os.Root rejects symlinks which
// resolve outside it, including absolute host pathnames. Non-regular input
// (including special devices and pipes) is rejected before it is parsed.
func arm64eRegular(root *os.Root, name string) (*os.File, error) {
	before, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(before, st) {
		f.Close()
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	return f, nil
}

type arm64eVersionInfo struct {
	build  string
	digest [sha256.Size]byte
}

func arm64eBuild(root *os.Root) (arm64eVersionInfo, error) {
	f, err := arm64eRegular(root, intelSystemVersionRel)
	if err != nil {
		return arm64eVersionInfo{}, err
	}
	defer f.Close()
	const maxPlist = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxPlist+1))
	if err != nil {
		return arm64eVersionInfo{}, err
	}
	if len(data) > maxPlist {
		return arm64eVersionInfo{}, fmt.Errorf("SystemVersion.plist exceeds size limit")
	}
	var version struct {
		ProductBuildVersion string
	}
	if _, err := plist.Unmarshal(data, &version); err != nil {
		return arm64eVersionInfo{}, err
	}
	if version.ProductBuildVersion == "" {
		return arm64eVersionInfo{}, fmt.Errorf("missing ProductBuildVersion")
	}
	return arm64eVersionInfo{build: version.ProductBuildVersion, digest: sha256.Sum256(data)}, nil
}

type arm64eCLIInfo struct {
	// Match the loader's arm64e preference when both slices are present.
	subtype   uint32
	cacheUUID [16]byte
}

func arm64eCLIHeaders(root *os.Root) (arm64eCLIInfo, error) {
	var infoOut arm64eCLIInfo
	f, err := arm64eRegular(root, intelDyldRel)
	if err != nil {
		return infoOut, err
	}
	info, err := inspectOpenedMachO(f, intelDyldRel)
	f.Close()
	if err != nil {
		return infoOut, err
	}
	supported := false
	for _, sl := range info.Slices {
		subtype := sl.CPUSubtype & machCPUSubtypeMask
		if sl.CPUType == machCPUTypeArm64 && (subtype == machCPUSubtypeArm64E || subtype == 0) {
			supported = true
			if subtype == machCPUSubtypeArm64E {
				infoOut.subtype = subtype
			}
		}
	}
	if !supported {
		return infoOut, fmt.Errorf("dyld has no supported ARM64e/ARM64 slice")
	}
	// Same search order as the translated CLI loader. The loader verifies all
	// declared subcaches at execution time; this step validates the main header
	// and file bounds only, never rewrites or patches any file.
	for _, rel := range intelSharedCacheDirCandidates[:2] {
		name := rel + "/dyld_shared_cache_arm64e"
		cache, err := arm64eRegular(root, name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return infoOut, err
		}
		defer cache.Close()
		st, err := cache.Stat()
		if err != nil {
			return infoOut, err
		}
		h, err := readCacheHeader(cache, st.Size())
		if err != nil {
			return infoOut, err
		}
		if err := validateDyldCacheMagic(h, "arm64e"); err != nil {
			return infoOut, err
		}
		if err := validateCacheFileIntegrity(cache, st.Size(), h); err != nil {
			return infoOut, err
		}
		if h.RawUUID == ([16]byte{}) {
			return infoOut, fmt.Errorf("arm64e cache header has an empty UUID")
		}
		infoOut.cacheUUID = h.RawUUID
		return infoOut, nil
	}
	return infoOut, fmt.Errorf("missing dyld_shared_cache_arm64e in the CLI cache directories")
}
