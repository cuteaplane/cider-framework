// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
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
	if err := os.WriteFile(mainPath, testMainCacheFile(arch, fam.mainUUID, symbolUUID, fam.subcaches), 0o644); err != nil {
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
	buf := make([]byte, testMainCacheFileSize)
	hdr := testCacheHeader(arch, uuid, symbolUUID, testSubcacheArrayOffset, uint32(len(subcaches)), true)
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
	return buf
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
