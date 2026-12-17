// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-plist"
)

const (
	testProductVersion      = "26.0"
	testProductBuild        = "25A1234"
	testSubcacheArrayOffset = 640
	testMappingFileOffset   = 0x1000
	testMappingSize         = 0x1000
	testMainCacheFileSize   = 0x2000
	testSubcacheFileSize    = 0x400
)

type testFatSlice struct {
	cpuType    uint32
	cpuSubtype uint32
	data       []byte
}

type testSubcacheSpec struct {
	suffix   string
	uuid     [16]byte
	vmOffset uint64
}

type testCacheFamily struct {
	arch      string
	mainRel   string
	mainUUID  [16]byte
	subcaches []testSubcacheSpec
}

func TestIntelInventoryCompleteSyntheticRoot(t *testing.T) {
	root, families := makeCompleteIntelRoot(t)

	report, err := InspectIntelMaterials(root)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Ready {
		t.Fatalf("complete synthetic root is not ready: missing=%v errors=%v", report.Missing, report.Errors)
	}
	if len(report.Missing) != 0 || len(report.Errors) != 0 {
		t.Fatalf("complete root has missing/errors: missing=%v errors=%v", report.Missing, report.Errors)
	}
	if report.SystemVersion == nil || !report.SystemVersion.Valid {
		t.Fatalf("SystemVersion not valid: %+v", report.SystemVersion)
	}
	if report.SystemVersion.ProductName != "macOS" ||
		report.SystemVersion.Version != testProductVersion ||
		report.SystemVersion.Build != testProductBuild {
		t.Fatalf("unexpected SystemVersion: %+v", report.SystemVersion)
	}
	if report.Dyld == nil || !report.Dyld.Valid || !report.Dyld.HasX86_64 {
		t.Fatalf("dyld not valid: %+v", report.Dyld)
	}
	if report.Dyld.Format != "fat" || report.Dyld.Magic != "FAT_MAGIC" {
		t.Fatalf("unexpected dyld container: %+v", report.Dyld)
	}
	if len(report.Dyld.Slices) != 2 {
		t.Fatalf("dyld slices = %+v, want 2", report.Dyld.Slices)
	}
	wantDyldArchs := map[string]bool{"arm64e": true, "x86_64": true}
	for _, sl := range report.Dyld.Slices {
		if !wantDyldArchs[sl.Architecture] {
			t.Errorf("unexpected dyld slice arch %q", sl.Architecture)
		}
		if sl.Size < machoHeaderSize64 {
			t.Errorf("dyld slice %q size = %d", sl.Architecture, sl.Size)
		}
	}

	if len(report.SharedCaches) != 2 {
		t.Fatalf("shared caches = %d, want 2: %+v", len(report.SharedCaches), report.SharedCaches)
	}
	for _, arch := range []string{"x86_64", "x86_64h"} {
		cache := findSharedCache(t, report, arch)
		if !cache.Valid {
			t.Fatalf("cache %s not valid: %+v errors=%v", arch, cache, report.Errors)
		}
		fam := families[arch]
		if cache.Magic != testCacheMagicString(arch) {
			t.Errorf("cache %s magic = %q", arch, cache.Magic)
		}
		if cache.UUID != formatUUID(fam.mainUUID[:]) {
			t.Errorf("cache %s uuid = %q, want %s", arch, cache.UUID, formatUUID(fam.mainUUID[:]))
		}
		if cache.FormatVersion != 19 || cache.Platform != 1 || cache.CacheType != 2 {
			t.Errorf("cache %s header fields = %+v", arch, cache)
		}
		if len(cache.Subcaches) != len(fam.subcaches) {
			t.Fatalf("cache %s subcaches = %d, want %d", arch, len(cache.Subcaches), len(fam.subcaches))
		}
		for i, want := range fam.subcaches {
			got := cache.Subcaches[i]
			if !got.Valid {
				t.Errorf("cache %s subcache %s not valid: %+v", arch, want.suffix, got)
			}
			if got.Suffix != want.suffix || got.UUID != formatUUID(want.uuid[:]) || got.VMOffset != want.vmOffset {
				t.Errorf("cache %s subcache %d = %+v, want suffix=%s uuid=%s vm=0x%x",
					arch, i, got, want.suffix, formatUUID(want.uuid[:]), want.vmOffset)
			}
			if got.Path != fam.mainRel+want.suffix {
				t.Errorf("cache %s subcache path = %q", arch, got.Path)
			}
			if got.Magic != testCacheMagicString(arch) || got.Size != testSubcacheFileSize {
				t.Errorf("cache %s subcache %s header = %+v", arch, want.suffix, got)
			}
			if want.suffix == ".symbols" && cache.SymbolFileUUID != formatUUID(want.uuid[:]) {
				t.Errorf("cache %s symbolFileUUID = %q, want %s", arch, cache.SymbolFileUUID, formatUUID(want.uuid[:]))
			}
		}
	}
	if !slices.Equal(report.Architectures, []string{"x86_64", "x86_64h"}) {
		t.Errorf("architectures = %v, want [x86_64 x86_64h]", report.Architectures)
	}
}

func TestIntelInventoryMissingSystemVersion(t *testing.T) {
	root, _ := makeCompleteIntelRoot(t)
	p := filepath.Join(root, filepath.FromSlash(intelSystemVersionRel))
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	report, err := InspectIntelMaterials(root)
	if err != nil {
		t.Fatal(err)
	}
	if report.Ready {
		t.Fatal("root without SystemVersion.plist reported ready")
	}
	if !slices.Equal(report.Missing, []string{intelSystemVersionRel}) {
		t.Fatalf("missing = %v, want [%s]", report.Missing, intelSystemVersionRel)
	}
	if report.SystemVersion != nil {
		t.Fatalf("SystemVersion should be nil when file is missing: %+v", report.SystemVersion)
	}
	if !hasInventoryError(report.Errors, "SystemVersion.plist", "missing") {
		t.Fatalf("missing SystemVersion error not reported: %+v", report.Errors)
	}
	if report.Dyld == nil || !report.Dyld.Valid {
		t.Fatalf("other materials should still be inspected: dyld=%+v errors=%v", report.Dyld, report.Errors)
	}
	for _, c := range report.SharedCaches {
		if !c.Valid {
			t.Fatalf("cache %s should still be valid: %+v", c.Architecture, c)
		}
	}
}

func TestIntelInventorySystemVersionValidation(t *testing.T) {
	t.Run("missing_build", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		writeTestSystemVersion(t, root, map[string]any{
			"ProductName":    "macOS",
			"ProductVersion": testProductVersion,
		})
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("SystemVersion without build reported ready")
		}
		if report.SystemVersion == nil || report.SystemVersion.Valid {
			t.Fatalf("SystemVersion should be parsed but invalid: %+v", report.SystemVersion)
		}
		if !hasInventoryError(report.Errors, "SystemVersion.plist", "ProductBuildVersion") {
			t.Fatalf("missing build error not reported: %+v", report.Errors)
		}
		if len(report.Missing) != 0 {
			t.Fatalf("present but malformed file must not be listed missing: %v", report.Missing)
		}
	})

	t.Run("malformed_plist", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		p := filepath.Join(root, filepath.FromSlash(intelSystemVersionRel))
		if err := os.WriteFile(p, []byte("not a plist"), 0o644); err != nil {
			t.Fatal(err)
		}
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("malformed SystemVersion.plist reported ready")
		}
		if !hasInventoryError(report.Errors, "SystemVersion.plist", "parse") {
			t.Fatalf("parse error not reported: %+v", report.Errors)
		}
	})
}

func TestIntelInventoryDyldArm64OnlyRejected(t *testing.T) {
	t.Run("thin_arm64", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		writeTestDyldFile(t, root, testMacho64Slice(machCPUTypeArm64, 0))
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("arm64-only dyld reported ready")
		}
		if report.Dyld == nil || report.Dyld.Valid || report.Dyld.HasX86_64 {
			t.Fatalf("arm64-only dyld should be invalid and lack x86_64: %+v", report.Dyld)
		}
		if len(report.Dyld.Slices) != 1 || report.Dyld.Slices[0].Architecture != "arm64" {
			t.Fatalf("dyld slices = %+v, want single arm64", report.Dyld.Slices)
		}
		if !hasInventoryError(report.Errors, "dyld", "CPU_TYPE_X86_64") {
			t.Fatalf("arm64 rejection reason not reported: %+v", report.Errors)
		}
		if len(report.Missing) != 0 {
			t.Fatalf("present arm64 dyld must not be listed missing: %v", report.Missing)
		}
	})

	t.Run("fat_arm64_only", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		writeTestDyldFile(t, root, testFatMachO([]testFatSlice{
			{cpuType: machCPUTypeArm64, cpuSubtype: 0, data: testMacho64Slice(machCPUTypeArm64, 0)},
			{cpuType: machCPUTypeArm64, cpuSubtype: machCPUSubtypeArm64E, data: testMacho64Slice(machCPUTypeArm64, machCPUSubtypeArm64E)},
		}))
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("arm64-only FAT dyld reported ready")
		}
		if report.Dyld == nil || report.Dyld.Valid || report.Dyld.HasX86_64 {
			t.Fatalf("arm64-only FAT dyld should be invalid: %+v", report.Dyld)
		}
		if len(report.Dyld.Slices) != 2 {
			t.Fatalf("dyld slices = %+v, want 2 arm64 slices", report.Dyld.Slices)
		}
		if !hasInventoryError(report.Errors, "dyld", "arm64") {
			t.Fatalf("arm64 FAT rejection reason not reported: %+v", report.Errors)
		}
	})
}

func TestIntelInventoryDyldFormatHandling(t *testing.T) {
	t.Run("thin_x86_64h_accepted", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		writeTestDyldFile(t, root, testMacho64Slice(machCPUTypeX86_64, machCPUSubtypeX86_64H))
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if !report.Ready {
			t.Fatalf("thin x86_64h dyld rejected: missing=%v errors=%v", report.Missing, report.Errors)
		}
		if report.Dyld == nil || !report.Dyld.Valid || !report.Dyld.HasX86_64 {
			t.Fatalf("dyld = %+v", report.Dyld)
		}
		if report.Dyld.Format != "thin" || report.Dyld.Magic != "MH_MAGIC_64" {
			t.Fatalf("dyld format/magic = %q/%q", report.Dyld.Format, report.Dyld.Magic)
		}
		if len(report.Dyld.Slices) != 1 || report.Dyld.Slices[0].Architecture != "x86_64h" {
			t.Fatalf("dyld slices = %+v", report.Dyld.Slices)
		}
		if !slices.Contains(report.Architectures, "x86_64h") {
			t.Fatalf("architectures = %v, want x86_64h", report.Architectures)
		}
	})

	t.Run("thin_32bit_rejected", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		b := make([]byte, 32)
		binary.LittleEndian.PutUint32(b[0:4], 0xfeedface) // MH_MAGIC (32-bit)
		binary.LittleEndian.PutUint32(b[4:8], machCPUTypeX86_64)
		binary.LittleEndian.PutUint32(b[8:12], 3)
		writeTestDyldFile(t, root, b)
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready || report.Dyld == nil || report.Dyld.Valid {
			t.Fatalf("32-bit dyld not rejected: %+v", report.Dyld)
		}
		if !hasInventoryError(report.Errors, "dyld", "32-bit") {
			t.Fatalf("32-bit rejection reason not reported: %+v", report.Errors)
		}
	})

	t.Run("bad_magic_rejected", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		writeTestDyldFile(t, root, []byte("this is not a Mach-O binary"))
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready || report.Dyld == nil || report.Dyld.Valid {
			t.Fatalf("garbage dyld not rejected: %+v", report.Dyld)
		}
		if !hasInventoryError(report.Errors, "dyld", "magic") {
			t.Fatalf("bad magic reason not reported: %+v", report.Errors)
		}
	})

	t.Run("fat_slice_out_of_bounds", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		fat := testFatMachO([]testFatSlice{
			{cpuType: machCPUTypeX86_64, cpuSubtype: 3, data: testMacho64Slice(machCPUTypeX86_64, 3)},
		})
		binary.BigEndian.PutUint32(fat[8+12:8+16], 0x7fffffff) // slice size past EOF
		writeTestDyldFile(t, root, fat)
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready || report.Dyld == nil || report.Dyld.Valid {
			t.Fatalf("out-of-bounds FAT slice not rejected: %+v", report.Dyld)
		}
		if !hasInventoryError(report.Errors, "dyld", "past EOF") {
			t.Fatalf("FAT bounds error not reported: %+v", report.Errors)
		}
	})

	t.Run("dyld_missing", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(intelDyldRel))); err != nil {
			t.Fatal(err)
		}
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("missing dyld reported ready")
		}
		if !slices.Equal(report.Missing, []string{intelDyldRel}) {
			t.Fatalf("missing = %v, want [%s]", report.Missing, intelDyldRel)
		}
		if !hasInventoryError(report.Errors, "dyld", "missing") {
			t.Fatalf("missing dyld error not reported: %+v", report.Errors)
		}
	})
}

func TestIntelInventorySharedCacheMagicMismatch(t *testing.T) {
	t.Run("invalid_magic", func(t *testing.T) {
		root, families := makeCompleteIntelRoot(t)
		mainPath := filepath.Join(root, filepath.FromSlash(families["x86_64"].mainRel))
		patchFile(t, mainPath, 0, []byte("bad_magic_bytes!"))
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("shared cache with bad magic reported ready")
		}
		cache := findSharedCache(t, report, "x86_64")
		if cache.Valid {
			t.Fatalf("bad-magic cache reported valid: %+v", cache)
		}
		if cache.Magic != "bad_magic_bytes!" {
			t.Errorf("cache magic diagnostic = %q", cache.Magic)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache", "magic") {
			t.Fatalf("magic error not reported: %+v", report.Errors)
		}
		if len(report.Missing) != 0 {
			t.Fatalf("present but malformed main cache must not be listed missing: %v", report.Missing)
		}
	})

	t.Run("wrong_arch_magic", func(t *testing.T) {
		root, families := makeCompleteIntelRoot(t)
		mainPath := filepath.Join(root, filepath.FromSlash(families["x86_64"].mainRel))
		patchFile(t, mainPath, 0, testCacheMagic("arm64"))
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("shared cache with wrong-arch magic reported ready")
		}
		cache := findSharedCache(t, report, "x86_64")
		if cache.Valid {
			t.Fatalf("wrong-arch cache reported valid: %+v", cache)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache", "does not match expected") {
			t.Fatalf("arch mismatch reason not reported: %+v", report.Errors)
		}
		if slices.Contains(report.Architectures, "x86_64h") == false {
			t.Fatalf("other valid cache architecture lost: %v", report.Architectures)
		}
	})

	t.Run("bad_subcache_magic", func(t *testing.T) {
		root, families := makeCompleteIntelRoot(t)
		subPath := filepath.Join(root, filepath.FromSlash(families["x86_64"].mainRel+".01"))
		patchFile(t, subPath, 0, []byte("wrong_sub_magic!"))
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("shared cache with bad subcache magic reported ready")
		}
		cache := findSharedCache(t, report, "x86_64")
		if cache.Valid {
			t.Fatalf("cache with bad subcache reported valid: %+v", cache)
		}
		sub := findSubcache(t, cache, ".01")
		if sub.Valid {
			t.Fatalf("bad-magic subcache reported valid: %+v", sub)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache_subcache", "magic") {
			t.Fatalf("subcache magic error not reported: %+v", report.Errors)
		}
	})
}

func TestIntelInventorySharedCacheMissingSubcache(t *testing.T) {
	t.Run("missing_numbered_subcache", func(t *testing.T) {
		root, families := makeCompleteIntelRoot(t)
		missingRel := families["x86_64"].mainRel + ".01"
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(missingRel))); err != nil {
			t.Fatal(err)
		}
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("cache with missing subcache reported ready")
		}
		if !slices.Equal(report.Missing, []string{missingRel}) {
			t.Fatalf("missing = %v, want [%s]", report.Missing, missingRel)
		}
		cache := findSharedCache(t, report, "x86_64")
		if cache.Valid {
			t.Fatalf("cache with missing subcache reported valid: %+v", cache)
		}
		sub := findSubcache(t, cache, ".01")
		if sub.Valid || sub.Path != missingRel {
			t.Fatalf("missing subcache entry = %+v", sub)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache_subcache", "missing") {
			t.Fatalf("missing subcache error not reported: %+v", report.Errors)
		}
		other := findSharedCache(t, report, "x86_64h")
		if !other.Valid {
			t.Fatalf("unrelated cache family should remain valid: %+v", other)
		}
	})

	t.Run("missing_symbols_subcache", func(t *testing.T) {
		root, families := makeCompleteIntelRoot(t)
		missingRel := families["x86_64h"].mainRel + ".symbols"
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(missingRel))); err != nil {
			t.Fatal(err)
		}
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("cache with missing symbols subcache reported ready")
		}
		if !slices.Equal(report.Missing, []string{missingRel}) {
			t.Fatalf("missing = %v, want [%s]", report.Missing, missingRel)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache_subcache", "missing") {
			t.Fatalf("missing symbols subcache error not reported: %+v", report.Errors)
		}
	})

	t.Run("truncated_subcache", func(t *testing.T) {
		root, families := makeCompleteIntelRoot(t)
		subPath := filepath.Join(root, filepath.FromSlash(families["x86_64"].mainRel+".01"))
		if err := os.WriteFile(subPath, []byte("short"), 0o644); err != nil {
			t.Fatal(err)
		}
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("cache with truncated subcache reported ready")
		}
		cache := findSharedCache(t, report, "x86_64")
		sub := findSubcache(t, cache, ".01")
		if sub.Valid {
			t.Fatalf("truncated subcache reported valid: %+v", sub)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache_subcache", "truncated dyld_cache_header") {
			t.Fatalf("truncation error not reported: %+v", report.Errors)
		}
		if len(report.Missing) != 0 {
			t.Fatalf("existing truncated file must not be listed missing: %v", report.Missing)
		}
	})

	t.Run("subcache_uuid_mismatch", func(t *testing.T) {
		root, families := makeCompleteIntelRoot(t)
		subPath := filepath.Join(root, filepath.FromSlash(families["x86_64"].mainRel+".01"))
		wrong := testUUID("not-the-declared-uuid")
		patchFile(t, subPath, dyldHeaderOffsetUUID, wrong[:])
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("cache with subcache UUID mismatch reported ready")
		}
		cache := findSharedCache(t, report, "x86_64")
		sub := findSubcache(t, cache, ".01")
		if sub.Valid {
			t.Fatalf("UUID-mismatched subcache reported valid: %+v", sub)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache_subcache", "UUID mismatch") {
			t.Fatalf("UUID mismatch error not reported: %+v", report.Errors)
		}
	})

	t.Run("main_mapping_out_of_bounds", func(t *testing.T) {
		root, families := makeCompleteIntelRoot(t)
		mainPath := filepath.Join(root, filepath.FromSlash(families["x86_64"].mainRel))
		// mapping_info[0].size is at mappingOffset+8.
		patchFile(t, mainPath, dyldCacheHeaderSize+8, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f})
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("cache with out-of-bounds mapping reported ready")
		}
		cache := findSharedCache(t, report, "x86_64")
		if cache.Valid {
			t.Fatalf("cache with invalid mapping reported valid: %+v", cache)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache", "past EOF") {
			t.Fatalf("mapping bounds error not reported: %+v", report.Errors)
		}
	})
}

func TestIntelInventorySingleCacheFamilyAndMissingCache(t *testing.T) {
	t.Run("single_x86_64h_family_accepted", func(t *testing.T) {
		root := t.TempDir()
		writeTestSystemVersion(t, root, nil)
		writeTestDyldFile(t, root, testMacho64Slice(machCPUTypeX86_64, 3))
		writeSharedCacheFamily(t, root, "x86_64h", []string{".01", ".symbols"})
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if !report.Ready {
			t.Fatalf("single x86_64h family rejected: missing=%v errors=%v", report.Missing, report.Errors)
		}
		if len(report.Missing) != 0 || len(report.Errors) != 0 {
			t.Fatalf("report has gaps: missing=%v errors=%v", report.Missing, report.Errors)
		}
		if len(report.SharedCaches) != 1 || !report.SharedCaches[0].Valid || report.SharedCaches[0].Architecture != "x86_64h" {
			t.Fatalf("shared caches = %+v", report.SharedCaches)
		}
		if !slices.Equal(report.Architectures, []string{"x86_64", "x86_64h"}) {
			t.Fatalf("architectures = %v", report.Architectures)
		}
	})

	t.Run("all_caches_missing", func(t *testing.T) {
		root, _ := makeCompleteIntelRoot(t)
		if err := os.RemoveAll(filepath.Join(root, filepath.FromSlash(intelSharedCacheDirRel))); err != nil {
			t.Fatal(err)
		}
		report, err := InspectIntelMaterials(root)
		if err != nil {
			t.Fatal(err)
		}
		if report.Ready {
			t.Fatal("root without any shared cache reported ready")
		}
		wantMissing := []string{
			intelSharedCacheDirRel + "/dyld_shared_cache_x86_64",
			intelSharedCacheDirRel + "/dyld_shared_cache_x86_64h",
		}
		if !slices.Equal(report.Missing, wantMissing) {
			t.Fatalf("missing = %v, want %v", report.Missing, wantMissing)
		}
		if len(report.SharedCaches) != 0 {
			t.Fatalf("shared caches = %v, want none", report.SharedCaches)
		}
		if !slices.Equal(report.Architectures, []string{"x86_64"}) {
			t.Fatalf("architectures = %v, want dyld's x86_64 slice only", report.Architectures)
		}
		if !hasInventoryError(report.Errors, "dyld_shared_cache", "no Intel shared cache") {
			t.Fatalf("missing shared cache reason not reported: %+v", report.Errors)
		}
		if report.SystemVersion == nil || !report.SystemVersion.Valid || report.Dyld == nil || !report.Dyld.Valid {
			t.Fatalf("other sections should remain valid: %+v", report)
		}
	})
}

func TestIntelInventoryEmptyDirectory(t *testing.T) {
	root := t.TempDir()
	report, err := InspectIntelMaterials(root)
	if err != nil {
		t.Fatal(err)
	}
	if report.Ready {
		t.Fatal("empty directory reported ready")
	}
	if report.SystemVersion != nil || report.Dyld != nil {
		t.Fatalf("empty root should not have parsed sections: %+v", report)
	}
	if len(report.SharedCaches) != 0 || len(report.Architectures) != 0 {
		t.Fatalf("empty root shared caches/architectures = %v / %v", report.SharedCaches, report.Architectures)
	}
	wantMissing := []string{
		intelSystemVersionRel,
		intelSharedCacheDirRel + "/dyld_shared_cache_x86_64",
		intelSharedCacheDirRel + "/dyld_shared_cache_x86_64h",
		intelDyldRel,
	}
	slices.Sort(wantMissing)
	if !slices.Equal(report.Missing, wantMissing) {
		t.Fatalf("missing = %v, want %v", report.Missing, wantMissing)
	}
	if len(report.Errors) != 3 {
		t.Fatalf("errors = %+v, want 3 reasons", report.Errors)
	}
	for _, e := range report.Errors {
		if e.Item == "" || e.Reason == "" {
			t.Errorf("incomplete error entry: %+v", e)
		}
	}
	for _, want := range []string{"SystemVersion.plist", "dyld", "dyld_shared_cache"} {
		if !hasInventoryError(report.Errors, want, "") {
			t.Errorf("missing error for %s: %+v", want, report.Errors)
		}
	}

	// The JSON report must keep empty lists as [], never null, so downstream
	// consumers can distinguish an empty inventory from an omitted field.
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"shared_caches":[]`, `"architectures":[]`, `"missing":[`} {
		if !bytes.Contains(raw, []byte(field)) {
			t.Errorf("JSON report lacks %s: %s", field, raw)
		}
	}
}

func TestIntelInventoryRootErrors(t *testing.T) {
	missingRoot := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := InspectIntelMaterials(missingRoot); err == nil {
		t.Fatal("missing root did not return an error")
	}
	if _, err := InspectIntelMaterials(""); err == nil {
		t.Fatal("empty root did not return an error")
	}
	fileRoot := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(fileRoot, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectIntelMaterials(fileRoot); err == nil {
		t.Fatal("file root did not return an error")
	}
}

func makeCompleteIntelRoot(t *testing.T) (string, map[string]testCacheFamily) {
	t.Helper()
	root := t.TempDir()
	writeTestSystemVersion(t, root, nil)
	writeTestDyldFile(t, root, testFatMachO([]testFatSlice{
		{cpuType: machCPUTypeArm64, cpuSubtype: machCPUSubtypeArm64E, data: testMacho64Slice(machCPUTypeArm64, machCPUSubtypeArm64E)},
		{cpuType: machCPUTypeX86_64, cpuSubtype: 3, data: testMacho64Slice(machCPUTypeX86_64, 3)},
	}))
	families := map[string]testCacheFamily{}
	families["x86_64"] = writeSharedCacheFamily(t, root, "x86_64", []string{".01", ".02.data", ".symbols"})
	families["x86_64h"] = writeSharedCacheFamily(t, root, "x86_64h", []string{".01", ".symbols"})
	return root, families
}

func writeTestSystemVersion(t *testing.T, root string, values map[string]any) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(intelSystemVersionRel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if values == nil {
		values = map[string]any{
			"ProductName":               "macOS",
			"ProductVersion":            testProductVersion,
			"ProductUserVisibleVersion": testProductVersion,
			"ProductBuildVersion":       testProductBuild,
		}
	}
	b, err := plist.Marshal(values, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func testMacho64Slice(cpuType, cpuSubtype uint32) []byte {
	b := make([]byte, machoHeaderSize64)
	binary.LittleEndian.PutUint32(b[0:4], 0xfeedfacf) // MH_MAGIC_64
	binary.LittleEndian.PutUint32(b[4:8], cpuType)
	binary.LittleEndian.PutUint32(b[8:12], cpuSubtype)
	binary.LittleEndian.PutUint32(b[12:16], 2) // MH_EXECUTE
	return b
}

func writeTestDyldFile(t *testing.T, root string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(intelDyldRel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func testFatMachO(slices []testFatSlice) []byte {
	tableLen := fatHeaderSize + len(slices)*fatArchSize32
	offsets := make([]int, len(slices))
	off := (tableLen + 15) &^ 15
	for i, s := range slices {
		offsets[i] = off
		off = (off + len(s.data) + 15) &^ 15
	}
	buf := make([]byte, off)
	binary.BigEndian.PutUint32(buf[0:4], fatHeaderMagicConst)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(slices)))
	for i, s := range slices {
		e := buf[fatHeaderSize+i*fatArchSize32 : fatHeaderSize+(i+1)*fatArchSize32]
		binary.BigEndian.PutUint32(e[0:4], s.cpuType)
		binary.BigEndian.PutUint32(e[4:8], s.cpuSubtype)
		binary.BigEndian.PutUint32(e[8:12], uint32(offsets[i]))
		binary.BigEndian.PutUint32(e[12:16], uint32(len(s.data)))
		binary.BigEndian.PutUint32(e[16:20], 4)
		copy(buf[offsets[i]:], s.data)
	}
	return buf
}

const fatHeaderMagicConst uint32 = 0xcafebabe

func testCacheMagicString(arch string) string {
	return strings.TrimRight(string(testCacheMagic(arch)), "\x00")
}

func testCacheMagic(arch string) []byte {
	var s string
	if arch == "x86_64" {
		s = "dyld_v1  " + arch
	} else {
		s = "dyld_v1 " + arch
	}
	b := make([]byte, 16)
	copy(b, s)
	return b
}

func testUUID(seed string) [16]byte {
	sum := sha256.Sum256([]byte(seed))
	var u [16]byte
	copy(u[:], sum[:16])
	if u == ([16]byte{}) {
		u[0] = 1
	}
	return u
}

func writeSharedCacheFamily(t *testing.T, root, arch string, suffixes []string) testCacheFamily {
	return writeSharedCacheFamilyWithImages(t, root, arch, suffixes, nil)
}

func writeSharedCacheFamilyWithImages(t *testing.T, root, arch string, suffixes, images []string) testCacheFamily {
	t.Helper()
	fam := testCacheFamily{
		arch:     arch,
		mainRel:  intelSharedCacheDirRel + "/dyld_shared_cache_" + arch,
		mainUUID: testUUID("main:" + arch),
	}
	var symbolUUID [16]byte
	for i, suffix := range suffixes {
		spec := testSubcacheSpec{
			suffix:   suffix,
			uuid:     testUUID(arch + suffix),
			vmOffset: uint64(i+1) * 0x10000,
		}
		fam.subcaches = append(fam.subcaches, spec)
		if suffix == ".symbols" {
			symbolUUID = spec.uuid
		}
	}

	dir := filepath.Join(root, filepath.FromSlash(intelSharedCacheDirRel))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(root, filepath.FromSlash(fam.mainRel))
	if err := os.WriteFile(mainPath, testMainCacheFileWithImages(arch, fam.mainUUID, symbolUUID, fam.subcaches, images), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, spec := range fam.subcaches {
		subPath := mainPath + spec.suffix
		if err := os.WriteFile(subPath, testSubcacheFile(arch, spec.uuid), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return fam
}

func testMainCacheFile(arch string, uuid, symbolUUID [16]byte, subcaches []testSubcacheSpec) []byte {
	return testMainCacheFileWithImages(arch, uuid, symbolUUID, subcaches, nil)
}

// testImageTableOffset sits between the subcache array and the mapping entry.
const testImageTableOffset = 0x600

func testMainCacheFileWithImages(arch string, uuid, symbolUUID [16]byte, subcaches []testSubcacheSpec, images []string) []byte {
	buf := make([]byte, testMainCacheFileSize)
	hdr := testCacheHeader(arch, uuid, symbolUUID, testSubcacheArrayOffset, uint32(len(subcaches)), true)
	if len(images) > 0 {
		binary.LittleEndian.PutUint32(hdr[dyldHeaderOffsetImagesOffset:dyldHeaderOffsetImagesOffset+4], testImageTableOffset)
		binary.LittleEndian.PutUint32(hdr[dyldHeaderOffsetImagesCount:dyldHeaderOffsetImagesCount+4], uint32(len(images)))
	}
	copy(buf, hdr)
	// One valid dyld_cache_mapping_info: address, size, fileOffset, maxProt, initProt.
	m := buf[dyldCacheHeaderSize : dyldCacheHeaderSize+dyldMappingInfoSize]
	binary.LittleEndian.PutUint64(m[0:8], 0x7ff800000000)
	binary.LittleEndian.PutUint64(m[8:16], testMappingSize)
	binary.LittleEndian.PutUint64(m[16:24], testMappingFileOffset)
	binary.LittleEndian.PutUint32(m[24:28], 7)
	binary.LittleEndian.PutUint32(m[28:32], 5)
	for i, spec := range subcaches {
		off := testSubcacheArrayOffset + i*dyldSubcacheEntrySize
		e := buf[off : off+dyldSubcacheEntrySize]
		copy(e[0:16], spec.uuid[:])
		binary.LittleEndian.PutUint64(e[16:24], spec.vmOffset)
		copy(e[24:56], []byte(spec.suffix))
	}
	writeTestImageTable(buf, images)
	return buf
}

// writeTestImageTable appends a dyld_cache_image_info table and its path strings.
func writeTestImageTable(buf []byte, images []string) {
	if len(images) == 0 {
		return
	}
	pos := testImageTableOffset + len(images)*dyldCacheImageInfoSize
	for i, image := range images {
		e := buf[testImageTableOffset+i*dyldCacheImageInfoSize:][:dyldCacheImageInfoSize]
		binary.LittleEndian.PutUint64(e[0:8], 0x7ff800000000+uint64(i)*0x1000)
		binary.LittleEndian.PutUint32(e[24:28], uint32(pos))
		copy(buf[pos:], image)
		pos += len(image) + 1
		if pos >= len(buf) {
			panic("test image table does not fit in the synthetic cache file")
		}
	}
}

func testSubcacheFile(arch string, uuid [16]byte) []byte {
	buf := make([]byte, testSubcacheFileSize)
	hdr := testCacheHeader(arch, uuid, [16]byte{}, 0, 0, false)
	copy(buf, hdr)
	return buf
}

func testCacheHeader(arch string, uuid, symbolUUID [16]byte, subArrayOff, subArrayCount uint32, withMapping bool) []byte {
	b := make([]byte, dyldCacheHeaderSize)
	copy(b[0:16], testCacheMagic(arch))
	binary.LittleEndian.PutUint32(b[dyldHeaderOffsetMappingOffset:dyldHeaderOffsetMappingOffset+4], dyldCacheHeaderSize)
	var mappingCount uint32
	if withMapping {
		mappingCount = 1
	}
	binary.LittleEndian.PutUint32(b[dyldHeaderOffsetMappingCount:dyldHeaderOffsetMappingCount+4], mappingCount)
	copy(b[dyldHeaderOffsetUUID:dyldHeaderOffsetUUID+16], uuid[:])
	binary.LittleEndian.PutUint64(b[dyldHeaderOffsetCacheType:dyldHeaderOffsetCacheType+8], 2)
	binary.LittleEndian.PutUint32(b[dyldHeaderOffsetPlatform:dyldHeaderOffsetPlatform+4], 1)
	b[dyldHeaderOffsetFormatVersion] = 19
	binary.LittleEndian.PutUint64(b[dyldHeaderOffsetSharedRegion:dyldHeaderOffsetSharedRegion+8], 0x7ff800000000)
	binary.LittleEndian.PutUint64(b[dyldHeaderOffsetSharedRegionLen:dyldHeaderOffsetSharedRegionLen+8], 0x4000)
	binary.LittleEndian.PutUint64(b[dyldHeaderOffsetMaxSlide:dyldHeaderOffsetMaxSlide+8], 0x1000)
	binary.LittleEndian.PutUint32(b[dyldHeaderOffsetSubcacheArray:dyldHeaderOffsetSubcacheArray+4], subArrayOff)
	binary.LittleEndian.PutUint32(b[dyldHeaderOffsetSubcacheCount:dyldHeaderOffsetSubcacheCount+4], subArrayCount)
	copy(b[dyldHeaderOffsetSymbolFileUUID:dyldHeaderOffsetSymbolFileUUID+16], symbolUUID[:])
	binary.LittleEndian.PutUint32(b[dyldHeaderOffsetCacheSubType:dyldHeaderOffsetCacheSubType+4], 1)
	return b
}

func patchFile(t *testing.T, path string, offset int64, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(data, offset); err != nil {
		t.Fatal(err)
	}
}

func findSharedCache(t *testing.T, report *IntelInventoryReport, arch string) IntelSharedCache {
	t.Helper()
	for _, c := range report.SharedCaches {
		if c.Architecture == arch {
			return c
		}
	}
	t.Fatalf("shared cache %s not found in %+v", arch, report.SharedCaches)
	return IntelSharedCache{}
}

func findSubcache(t *testing.T, cache IntelSharedCache, suffix string) IntelSubcache {
	t.Helper()
	for _, sc := range cache.Subcaches {
		if sc.Suffix == suffix {
			return sc
		}
	}
	t.Fatalf("subcache %s not found in %+v", suffix, cache.Subcaches)
	return IntelSubcache{}
}

func hasInventoryError(errs []IntelInventoryError, itemContains, reasonContains string) bool {
	for _, e := range errs {
		if !strings.Contains(e.Item, itemContains) {
			continue
		}
		if reasonContains == "" || strings.Contains(e.Reason, reasonContains) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Phase 2 task B: per-profile inventory tests.
// ---------------------------------------------------------------------------

// testMacho64WithDeps builds a thin x86_64 Mach-O whose load commands declare
// dylib references and rpaths, so dependency resolution can be exercised.
func testMacho64WithDeps(cpuType, cpuSubtype uint32, deps, rpaths []string) []byte {
	body := make([]byte, 0, 512)
	ncmds := 0
	appendCmd := func(cmd, nameOffset uint32, name string) {
		size := int(nameOffset) + len(name) + 1
		if size%8 != 0 {
			size += 8 - size%8
		}
		c := make([]byte, size)
		binary.LittleEndian.PutUint32(c[0:4], cmd)
		binary.LittleEndian.PutUint32(c[4:8], uint32(size))
		binary.LittleEndian.PutUint32(c[8:12], nameOffset)
		copy(c[nameOffset:], name)
		body = append(body, c...)
		ncmds++
	}
	for _, dep := range deps {
		appendCmd(intelLCLoadDylib, 24, dep)
	}
	for _, rp := range rpaths {
		appendCmd(intelLCRPath, 12, rp)
	}
	buf := make([]byte, machoHeaderSize64+len(body))
	binary.LittleEndian.PutUint32(buf[0:4], 0xfeedfacf) // MH_MAGIC_64
	binary.LittleEndian.PutUint32(buf[4:8], cpuType)
	binary.LittleEndian.PutUint32(buf[8:12], cpuSubtype)
	binary.LittleEndian.PutUint32(buf[12:16], 2) // MH_EXECUTE
	binary.LittleEndian.PutUint32(buf[16:20], uint32(ncmds))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(len(body)))
	copy(buf[machoHeaderSize64:], body)
	return buf
}

func writeTestFileAt(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(intelRelPath(rel)))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(p); err == nil && st.IsDir() {
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeTestDirAt(t *testing.T, root, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(intelRelPath(rel)))
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

// makeProfileTestRoot builds a synthetic Intel root that satisfies every item
// of the given profiles (required and optional), including their cache images.
func makeProfileTestRoot(t *testing.T, profiles ...IntelProfile) string {
	t.Helper()
	root := t.TempDir()
	writeTestSystemVersion(t, root, nil)
	writeTestDyldFile(t, root, testFatMachO([]testFatSlice{
		{cpuType: machCPUTypeArm64, cpuSubtype: machCPUSubtypeArm64E, data: testMacho64Slice(machCPUTypeArm64, machCPUSubtypeArm64E)},
		{cpuType: machCPUTypeX86_64, cpuSubtype: 3, data: testMacho64Slice(machCPUTypeX86_64, 3)},
	}))
	images := []string{}
	for _, profile := range profiles {
		spec, ok := IntelProfileSpecFor(profile)
		if !ok {
			t.Fatalf("no spec for profile %q", profile)
		}
		items := append([]IntelProfileItem{}, spec.Required...)
		items = append(items, spec.Optional...)
		for _, item := range items {
			switch item.Kind {
			case IntelItemCacheImage:
				images = append(images, item.Paths[0])
			case IntelItemDirectory:
				writeTestDirAt(t, root, item.Paths[0])
			case IntelItemData:
				writeTestFileAt(t, root, item.Paths[0], []byte("<plist version=\"1.0\"><dict/></plist>"))
			default:
				writeTestFileAt(t, root, item.Paths[0], testMacho64Slice(machCPUTypeX86_64, 3))
			}
		}
	}
	writeSharedCacheFamilyWithImages(t, root, "x86_64", []string{".01", ".symbols"}, normalizeSorted(images))
	return root
}

func profileItemByName(t *testing.T, profile IntelProfile, name string) IntelProfileItem {
	t.Helper()
	spec, ok := IntelProfileSpecFor(profile)
	if !ok {
		t.Fatalf("no spec for profile %q", profile)
	}
	for _, item := range append(append([]IntelProfileItem{}, spec.Required...), spec.Optional...) {
		if item.Name == name {
			return item
		}
	}
	t.Fatalf("profile %q has no item %q", profile, name)
	return IntelProfileItem{}
}

func snapshotIntelTree(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		snap[filepath.ToSlash(rel)] = fmt.Sprintf("%v|%d|%d", info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestIntelProfileReadyThenMissing(t *testing.T) {
	cases := []struct {
		profile     IntelProfile
		removeItem  string
		missingPath string
	}{
		{IntelProfileCLI, "shell", "bin/sh"},
		{IntelProfileServices, "launchd", "sbin/launchd"},
		{IntelProfileDisplay, "windowserver", "System/Library/CoreServices/WindowServer"},
		{IntelProfileAudio, "coreaudiod", "usr/sbin/coreaudiod"},
	}
	for _, tc := range cases {
		t.Run(string(tc.profile), func(t *testing.T) {
			root := makeProfileTestRoot(t, tc.profile)
			rep, err := InspectIntelProfile(root, tc.profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.Ready {
				t.Fatalf("%s root not ready: missing=%v optional=%v errors=%v unresolved=%v",
					tc.profile, rep.Missing, rep.OptionalMissing, rep.Errors, rep.Unresolved)
			}
			if len(rep.Missing) != 0 {
				t.Fatalf("%s ready but missing=%v", tc.profile, rep.Missing)
			}
			if rep.Build != testProductBuild || rep.Version != testProductVersion {
				t.Fatalf("%s build/version = %q/%q", tc.profile, rep.Build, rep.Version)
			}
			if rep.CacheImageCount == 0 {
				t.Fatalf("%s has no cache images", tc.profile)
			}

			item := profileItemByName(t, tc.profile, tc.removeItem)
			if err := os.Remove(filepath.Join(root, filepath.FromSlash(intelRelPath(item.Paths[0])))); err != nil {
				t.Fatal(err)
			}
			rep2, err := InspectIntelProfile(root, tc.profile, IntelProfileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if rep2.Ready {
				t.Fatalf("%s root still ready after removing %s", tc.profile, tc.removeItem)
			}
			if !slices.Contains(rep2.Missing, tc.missingPath) {
				t.Fatalf("%s missing = %v, want %q", tc.profile, rep2.Missing, tc.missingPath)
			}
		})
	}
}

func TestIntelProfileCacheImageAbsent(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileDisplay)
	// Rewrite the x86_64 cache without the IOKit image.
	images := []string{
		"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight",
		"/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface",
		"/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics",
	}
	writeSharedCacheFamilyWithImages(t, root, "x86_64", []string{".01", ".symbols"}, images)
	rep, err := InspectIntelProfile(root, IntelProfileDisplay, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ready {
		t.Fatal("display profile without IOKit cache image reported ready")
	}
	if !slices.Contains(rep.Missing, "System/Library/Frameworks/IOKit.framework/Versions/A/IOKit") {
		t.Fatalf("missing = %v, want IOKit image", rep.Missing)
	}
}

func TestIntelProfileArm64SliceRejected(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI)
	writeTestFileAt(t, root, "bin/sh", testMacho64Slice(machCPUTypeArm64, 0))
	rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ready {
		t.Fatal("cli profile with arm64-only shell reported ready")
	}
	var shell IntelItemReport
	for _, item := range rep.Items {
		if item.Name == "shell" {
			shell = item
		}
	}
	if shell.Valid || shell.Missing {
		t.Fatalf("arm64 shell item = %+v, want present but invalid", shell)
	}
	if !slices.Equal(shell.Archs, []string{"arm64"}) {
		t.Fatalf("shell archs = %v", shell.Archs)
	}
	if !hasInventoryError(rep.Errors, "shell", "no x86_64/x86_64h slice") {
		t.Fatalf("arm64 rejection not reported: %+v", rep.Errors)
	}
	if len(rep.Missing) != 0 {
		t.Fatalf("present arm64 file must not be listed missing: %v", rep.Missing)
	}
}

func TestIntelProfileBuildMismatch(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI)
	rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{ExpectedBuild: "24H241"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ready {
		t.Fatal("profile with mismatched build reported ready")
	}
	if !hasInventoryError(rep.Errors, "system_build", "build mismatch") {
		t.Fatalf("build mismatch not reported: %+v", rep.Errors)
	}
	// The matching build must be accepted.
	ok, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{ExpectedBuild: testProductBuild})
	if err != nil {
		t.Fatal(err)
	}
	if !ok.Ready {
		t.Fatalf("profile with matching build not ready: %v/%v", ok.Missing, ok.Errors)
	}
}

func TestIntelProfileSharedCacheMissingSubcache(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI)
	sub := intelSharedCacheDirRel + "/dyld_shared_cache_x86_64.01"
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(sub))); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Ready {
		t.Fatal("cli profile with missing cache subcache reported ready")
	}
	if !slices.Contains(rep.Missing, sub) {
		t.Fatalf("missing = %v, want %q", rep.Missing, sub)
	}
}

func TestIntelProfileDangerousSymlink(t *testing.T) {
	t.Run("escaping_relative_link", func(t *testing.T) {
		root := makeProfileTestRoot(t, IntelProfileCLI)
		real := filepath.Join(root, "bin", "sh.real")
		if err := os.Rename(filepath.Join(root, "bin", "sh"), real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../../outside/sh", filepath.Join(root, "bin", "sh")); err != nil {
			t.Fatal(err)
		}
		rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Ready {
			t.Fatal("profile with escaping symlink reported ready")
		}
		found := false
		for _, s := range rep.Symlinks {
			if s.Path == "bin/sh" && s.Dangerous {
				found = true
			}
		}
		if !found {
			t.Fatalf("dangerous symlink not reported: %+v", rep.Symlinks)
		}
	})

	t.Run("absolute_inside_root_allowed", func(t *testing.T) {
		root := makeProfileTestRoot(t, IntelProfileCLI)
		real := filepath.Join(root, "bin", "sh.real")
		if err := os.Rename(filepath.Join(root, "bin", "sh"), real); err != nil {
			t.Fatal(err)
		}
		// A guest absolute link that stays inside the inspected root.
		if err := os.Symlink("/bin/sh.real", filepath.Join(root, "bin", "sh")); err != nil {
			t.Fatal(err)
		}
		rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Ready {
			t.Fatalf("profile with absolute inside-root link not ready: missing=%v errors=%v symlinks=%+v",
				rep.Missing, rep.Errors, rep.Symlinks)
		}
		recorded := false
		for _, s := range rep.Symlinks {
			if s.Path == "bin/sh" {
				if s.Dangerous {
					t.Fatalf("absolute inside-root link marked dangerous: %+v", s)
				}
				recorded = true
			}
		}
		if !recorded {
			t.Fatalf("absolute symlink was not recorded: %+v", rep.Symlinks)
		}
	})
}

func TestIntelProfileOptionalDiagnosticsDoNotBlock(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI, IntelProfileAudio)
	for _, diag := range []struct {
		profile IntelProfile
		name    string
	}{
		{IntelProfileCLI, "launchctl"},
		{IntelProfileAudio, "afplay"},
		{IntelProfileAudio, "say"},
	} {
		item := profileItemByName(t, diag.profile, diag.name)
		for _, candidate := range item.Paths {
			p := filepath.Join(root, filepath.FromSlash(intelRelPath(candidate)))
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
	}
	cli, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !cli.Ready {
		t.Fatalf("cli not ready without diagnostic launchctl: missing=%v errors=%v", cli.Missing, cli.Errors)
	}
	if !slices.Contains(cli.OptionalMissing, "bin/launchctl") {
		t.Fatalf("missing diagnostic not recorded: %v", cli.OptionalMissing)
	}
	audio, err := InspectIntelProfile(root, IntelProfileAudio, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !audio.Ready {
		t.Fatalf("audio not ready without diagnostic afplay/say: missing=%v errors=%v", audio.Missing, audio.Errors)
	}
	if !slices.Contains(audio.OptionalMissing, "usr/bin/afplay") {
		t.Fatalf("missing afplay not recorded: %v", audio.OptionalMissing)
	}
}

func TestIntelProfileSelfBuiltClientSatisfiesItem(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileAudio)
	hal := filepath.Join(root, filepath.FromSlash("System/Library/Audio/Plug-Ins/HAL"))
	if err := os.RemoveAll(hal); err != nil {
		t.Fatal(err)
	}
	withBuilt := IntelProfileOptions{SelfBuilt: []string{"hal_plugins_dir"}}
	rep, err := InspectIntelProfile(root, IntelProfileAudio, withBuilt)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Ready {
		t.Fatalf("audio profile with self-built HAL not ready: missing=%v errors=%v", rep.Missing, rep.Errors)
	}
	var halItem IntelItemReport
	for _, item := range rep.Items {
		if item.Name == "hal_plugins_dir" {
			halItem = item
		}
	}
	if halItem.SatisfiedBy == "" {
		t.Fatalf("self-built HAL item not marked satisfied: %+v", halItem)
	}
	// Without the declaration it must fail.
	plain, err := InspectIntelProfile(root, IntelProfileAudio, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Ready {
		t.Fatal("audio profile without HAL dir reported ready without self-built declaration")
	}
}

func TestIntelProfileUnresolvedDependency(t *testing.T) {
	t.Run("missing_dylib", func(t *testing.T) {
		root := makeProfileTestRoot(t, IntelProfileCLI)
		writeTestFileAt(t, root, "bin/sh", testMacho64WithDeps(machCPUTypeX86_64, 3, []string{"/usr/lib/libMissing.dylib"}, nil))
		rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Ready {
			t.Fatal("cli with unresolved dependency reported ready")
		}
		if len(rep.Unresolved) != 1 || rep.Unresolved[0].Dependency != "/usr/lib/libMissing.dylib" || !rep.Unresolved[0].Required {
			t.Fatalf("unresolved = %+v", rep.Unresolved)
		}
	})

	t.Run("cache_dependency_resolved", func(t *testing.T) {
		root := makeProfileTestRoot(t, IntelProfileCLI)
		writeTestFileAt(t, root, "bin/sh", testMacho64WithDeps(machCPUTypeX86_64, 3, []string{"/usr/lib/libSystem.B.dylib"}, nil))
		rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Ready {
			t.Fatalf("cli with cache-resolved dependency not ready: unresolved=%+v", rep.Unresolved)
		}
		if len(rep.Unresolved) != 0 {
			t.Fatalf("unresolved = %+v", rep.Unresolved)
		}
	})

	t.Run("rpath_dependency_resolved", func(t *testing.T) {
		root := makeProfileTestRoot(t, IntelProfileCLI)
		writeTestFileAt(t, root, "opt/guest/lib/libfoo.dylib", testMacho64Slice(machCPUTypeX86_64, 3))
		writeTestFileAt(t, root, "bin/sh", testMacho64WithDeps(
			machCPUTypeX86_64, 3,
			[]string{"@rpath/libfoo.dylib"},
			[]string{"/opt/guest/lib"},
		))
		rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Ready {
			t.Fatalf("cli with rpath-resolved dependency not ready: unresolved=%+v", rep.Unresolved)
		}
	})
}

func TestIntelProfileReadOnly(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfiles()...)
	before := snapshotIntelTree(t, root)
	for _, profile := range IntelProfiles() {
		if _, err := InspectIntelProfile(root, profile, IntelProfileOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	after := snapshotIntelTree(t, root)
	if len(before) != len(after) {
		t.Fatalf("inspection changed the file tree: %d -> %d entries", len(before), len(after))
	}
	for rel, want := range before {
		if got, ok := after[rel]; !ok || got != want {
			t.Fatalf("inspection modified %q: %q -> %q", rel, want, got)
		}
	}
}

func TestIntelProfileJSONShape(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI)
	rep, err := InspectIntelProfile(root, IntelProfileCLI, IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalIntelProfileJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		`"profile": "cli"`, `"ready": true`, `"build": "` + testProductBuild + `"`,
		`"missing": []`, `"unresolved_dependencies": []`, `"symlinks": []`, `"items": [`,
	} {
		if !bytes.Contains(raw, []byte(field)) {
			t.Errorf("JSON report lacks %s\n%s", field, raw)
		}
	}
}

// writeSharedCacheFamilyAtSeeded writes a cache family into an arbitrary directory
// (not just System/Library/dyld) so the multi-directory search can be exercised.
func writeSharedCacheFamilyAtSeeded(t *testing.T, root, dirRel, arch, seed string, suffixes []string) testCacheFamily {
	t.Helper()
	fam := testCacheFamily{
		arch:     arch,
		mainRel:  dirRel + "/dyld_shared_cache_" + arch,
		mainUUID: testUUID("main:" + seed + arch),
	}
	var symbolUUID [16]byte
	for i, suffix := range suffixes {
		spec := testSubcacheSpec{
			suffix:   suffix,
			uuid:     testUUID(seed + arch + suffix),
			vmOffset: uint64(i+1) * 0x10000,
		}
		fam.subcaches = append(fam.subcaches, spec)
		if suffix == ".symbols" {
			symbolUUID = spec.uuid
		}
	}
	dir := filepath.Join(root, filepath.FromSlash(dirRel))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(root, filepath.FromSlash(fam.mainRel))
	if err := os.WriteFile(mainPath, testMainCacheFileWithImages(arch, fam.mainUUID, symbolUUID, fam.subcaches, nil), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, spec := range fam.subcaches {
		if err := os.WriteFile(mainPath+spec.suffix, testSubcacheFile(arch, spec.uuid), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return fam
}

// The Preboot Cryptex dyld directory that the loader searches must be found even when
// System/Library/dyld has no cache.
func TestIntelInventoryCryptexSharedCacheSearched(t *testing.T) {
	root := t.TempDir()
	writeTestSystemVersion(t, root, nil)
	writeTestDyldFile(t, root, testFatMachO([]testFatSlice{
		{cpuType: machCPUTypeX86_64, cpuSubtype: 3, data: testMacho64Slice(machCPUTypeX86_64, 3)},
	}))
	const prebootDyld = "System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"
	writeSharedCacheFamilyAtSeeded(t, root, prebootDyld, "x86_64", "preboot", []string{".01", ".symbols"})

	report, err := InspectIntelMaterials(root)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Ready {
		t.Fatalf("preboot Cryptex cache not accepted: missing=%v errors=%v", report.Missing, report.Errors)
	}
	if len(report.SharedCaches) != 1 || report.SharedCaches[0].Architecture != "x86_64" {
		t.Fatalf("shared caches = %+v", report.SharedCaches)
	}
	if !strings.HasPrefix(report.SharedCaches[0].Path, prebootDyld+"/") {
		t.Fatalf("cache path = %q, want under %q", report.SharedCaches[0].Path, prebootDyld)
	}
}

// Two directories holding the same architecture with different UUIDs are a conflict,
// reported with both directories and UUIDs; the caches are not stitched together.
func TestIntelInventorySharedCacheConflict(t *testing.T) {
	root := t.TempDir()
	writeTestSystemVersion(t, root, nil)
	writeTestDyldFile(t, root, testFatMachO([]testFatSlice{
		{cpuType: machCPUTypeX86_64, cpuSubtype: 3, data: testMacho64Slice(machCPUTypeX86_64, 3)},
	}))
	writeSharedCacheFamilyAtSeeded(t, root, intelSharedCacheDirRel, "x86_64", "first", []string{".01", ".symbols"})
	const prebootDyld = "System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"
	writeSharedCacheFamilyAtSeeded(t, root, prebootDyld, "x86_64", "second", []string{".01", ".symbols"})

	report, err := InspectIntelMaterials(root)
	if err != nil {
		t.Fatal(err)
	}
	if report.Ready {
		t.Fatal("conflicting caches reported ready")
	}
	var found bool
	for _, e := range report.Errors {
		if e.Item == "dyld_shared_cache" && strings.Contains(e.Reason, "conflicting cache groups") &&
			strings.Contains(e.Reason, intelSharedCacheDirRel) && strings.Contains(e.Reason, prebootDyld) &&
			strings.Contains(e.Reason, "UUID") {
			found = true
		}
	}
	if !found {
		t.Fatalf("conflict not reported with both dirs and UUIDs: %+v", report.Errors)
	}
	// It inspects only the first (loader-priority) directory; it does not merge the other.
	if len(report.SharedCaches) != 1 || !strings.HasPrefix(report.SharedCaches[0].Path, intelSharedCacheDirRel+"/") {
		t.Fatalf("shared caches were stitched or chosen wrong: %+v", report.SharedCaches)
	}
}
