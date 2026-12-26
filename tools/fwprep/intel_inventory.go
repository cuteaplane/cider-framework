// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/blacktop/go-plist"
)

// IntelInventory inspects a directory holding an installed copy (or unpacked
// tree) of an Intel macOS system volume. It is strictly read-only and never
// treats absent or malformed pieces as usable. Phase 1B's intel-import builds
// on this report before importing or running any guest material.

const (
	intelSystemVersionRel  = "System/Library/CoreServices/SystemVersion.plist"
	intelDyldRel           = "usr/lib/dyld"
	intelSharedCacheDirRel = "System/Library/dyld"

	// Mach-O and fat header constants (public mach-o/loader.h and mach-o/fat.h
	// layouts; parsed clean-room here).
	machCPUTypeX86_64     uint32 = 0x01000007
	machCPUTypeArm64      uint32 = 0x0100000C
	machCPUSubtypeX86_64H uint32 = 8
	machCPUSubtypeArm64E  uint32 = 2
	machCPUSubtypeMask    uint32 = 0x00FFFFFF
	machoHeaderSize64            = 32
	fatHeaderSize                = 8
	fatArchSize32                = 20
	fatArchSize64                = 32
	maxFatSlices                 = 128

	// dyld_cache_header field offsets and structure sizes. These follow the
	// public layout documented in Apple's open-source dyld
	// include/mach-o/dyld_cache_format.h; this parser is clean-room and does
	// not copy Apple code.
	dyldCacheHeaderSize             = 552
	dyldHeaderOffsetMappingOffset   = 16
	dyldHeaderOffsetMappingCount    = 20
	dyldHeaderOffsetCodeSigOffset   = 40
	dyldHeaderOffsetCodeSigSize     = 48
	dyldHeaderOffsetUUID            = 88
	dyldHeaderOffsetCacheType       = 104
	dyldHeaderOffsetPlatform        = 216
	dyldHeaderOffsetFormatVersion   = 220
	dyldHeaderOffsetSharedRegion    = 224
	dyldHeaderOffsetSharedRegionLen = 232
	dyldHeaderOffsetMaxSlide        = 240
	dyldHeaderOffsetSubcacheArray   = 392
	dyldHeaderOffsetSubcacheCount   = 396
	dyldHeaderOffsetSymbolFileUUID  = 400
	dyldHeaderOffsetImagesOffset    = 448
	dyldHeaderOffsetImagesCount     = 452
	dyldHeaderOffsetCacheSubType    = 456
	dyldMappingInfoSize             = 32
	dyldSubcacheEntrySize           = 56
	maxSubcaches                    = 64
	maxMappings                     = 4096
)

// intelSharedCacheDirCandidates lists the directories searched for the Intel dyld
// shared cache, in the same priority order as
// ports/upstream/loader/loader_cache.cpp:shared_cache_dir(). The manifest and the
// runtime must pick the same complete, CPU-appropriate cache group.
var intelSharedCacheDirCandidates = []string{
	intelSharedCacheDirRel, // System/Library/dyld
	"System/Cryptexes/OS/System/Library/dyld",
	"System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
	"System/Library/Caches/com.apple.dyld",
}

// IntelInventoryError records one reason why a required item is missing or
// unusable. Path is relative to the inspected root and uses forward slashes.
type IntelInventoryError struct {
	Item   string `json:"item"`
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"`
}

func (e IntelInventoryError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("%s (%s): %s", e.Item, e.Path, e.Reason)
	}
	return fmt.Sprintf("%s: %s", e.Item, e.Reason)
}

// IntelSystemVersion is the parsed contents of SystemVersion.plist.
type IntelSystemVersion struct {
	Path        string `json:"path"`
	Valid       bool   `json:"valid"`
	ProductName string `json:"product_name,omitempty"`
	Version     string `json:"version"`
	Build       string `json:"build"`
}

// IntelMachOSlice describes one architecture slice in /usr/lib/dyld.
type IntelMachOSlice struct {
	Architecture string `json:"architecture"`
	CPUType      uint32 `json:"cpu_type"`
	CPUSubtype   uint32 `json:"cpu_subtype"`
	Offset       uint64 `json:"offset"`
	Size         uint64 `json:"size"`
}

// IntelMachOInfo describes one Mach-O/FAT container. It is used for
// /usr/lib/dyld and for every profile executable and dylib, so the load-command
// fields are only filled in when a 64-bit slice can be parsed.
type IntelMachOInfo struct {
	Path      string            `json:"path"`
	Valid     bool              `json:"valid"`
	Format    string            `json:"format,omitempty"`
	Magic     string            `json:"magic,omitempty"`
	Slices    []IntelMachOSlice `json:"slices"`
	HasX86_64 bool              `json:"has_x86_64"`

	// InstallName is the LC_ID_DYLIB name; Dependencies lists every
	// LC_LOAD_DYLIB/weak/reexport/upward/lazy reference of the x86_64 slice.
	InstallName  string            `json:"install_name,omitempty"`
	Dependencies []IntelMachODylib `json:"dependencies,omitempty"`
	RPaths       []string          `json:"rpaths,omitempty"`
}

// IntelSubcache describes one declared dyld shared-cache subcache file.
type IntelSubcache struct {
	Suffix   string `json:"suffix"`
	Path     string `json:"path,omitempty"`
	UUID     string `json:"uuid"`
	VMOffset uint64 `json:"vm_offset"`
	Valid    bool   `json:"valid"`
	Magic    string `json:"magic,omitempty"`
	Size     int64  `json:"size,omitempty"`
}

// IntelSharedCache describes one Intel shared-cache family (x86_64 or
// x86_64h), including its parsed header and every declared subcache.
type IntelSharedCache struct {
	Architecture      string          `json:"architecture"`
	Path              string          `json:"path"`
	Valid             bool            `json:"valid"`
	Magic             string          `json:"magic,omitempty"`
	UUID              string          `json:"uuid,omitempty"`
	SymbolFileUUID    string          `json:"symbol_file_uuid,omitempty"`
	FormatVersion     uint8           `json:"format_version,omitempty"`
	CacheType         uint64          `json:"cache_type,omitempty"`
	Platform          uint32          `json:"platform,omitempty"`
	SharedRegionStart uint64          `json:"shared_region_start,omitempty"`
	SharedRegionSize  uint64          `json:"shared_region_size,omitempty"`
	MaxSlide          uint64          `json:"max_slide,omitempty"`
	Subcaches         []IntelSubcache `json:"subcaches"`
}

// IntelInventoryReport is the complete structured result of inspecting an
// Intel macOS root. Ready is true only when every required item was present,
// parsed, validated, and compatible with x86_64.
type IntelInventoryReport struct {
	Root          string                `json:"root"`
	Ready         bool                  `json:"ready"`
	SystemVersion *IntelSystemVersion   `json:"system_version,omitempty"`
	Dyld          *IntelMachOInfo       `json:"dyld,omitempty"`
	SharedCaches  []IntelSharedCache    `json:"shared_caches"`
	Architectures []string              `json:"architectures"`
	Missing       []string              `json:"missing"`
	Errors        []IntelInventoryError `json:"errors"`
}

// InspectIntelMaterials performs a read-only inventory of root. It returns an
// error only when root itself cannot be inspected; missing or invalid materials
// are reported in the returned report so callers can display exact gaps.
func InspectIntelMaterials(root string) (*IntelInventoryReport, error) {
	if root == "" {
		return nil, fmt.Errorf("intel inventory: empty root path")
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("intel inventory root %q: %w", root, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("intel inventory root %q: not a directory", root)
	}

	report := &IntelInventoryReport{
		Root:          root,
		SharedCaches:  []IntelSharedCache{},
		Architectures: []string{},
		Missing:       []string{},
		Errors:        []IntelInventoryError{},
	}

	// SystemVersion.plist.
	sysVer, missing, errs := inspectSystemVersion(root, intelSystemVersionRel)
	if sysVer != nil {
		report.SystemVersion = sysVer
	}
	report.Missing = append(report.Missing, missing...)
	report.Errors = append(report.Errors, errs...)

	// /usr/lib/dyld.
	dyldAbs := filepath.Join(root, filepath.FromSlash(intelDyldRel))
	if _, err := os.Stat(dyldAbs); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			report.Missing = append(report.Missing, intelDyldRel)
			report.Errors = append(report.Errors, IntelInventoryError{
				Item:   "dyld",
				Path:   intelDyldRel,
				Reason: "missing file",
			})
		} else {
			report.Errors = append(report.Errors, IntelInventoryError{
				Item:   "dyld",
				Path:   intelDyldRel,
				Reason: fmt.Sprintf("stat: %v", err),
			})
		}
	} else {
		info, inspectErr := inspectDyld(dyldAbs, intelDyldRel)
		report.Dyld = info
		if inspectErr != nil {
			info.Valid = false
			report.Errors = append(report.Errors, IntelInventoryError{
				Item:   "dyld",
				Path:   intelDyldRel,
				Reason: inspectErr.Error(),
			})
		} else {
			info.Valid = true
		}
		for _, sl := range info.Slices {
			if sl.CPUType == machCPUTypeX86_64 {
				report.Architectures = append(report.Architectures, sl.Architecture)
			}
		}
	}

	// Intel dyld shared caches: at least one of x86_64 / x86_64h must exist,
	// and every present family must be complete and internally consistent.
	//
	// The cache may live in several directories; the loader
	// (ports/upstream/loader/loader_cache.cpp:shared_cache_dir) checks them in a
	// fixed order. We search the same directories in the same order, choose the
	// first complete group per architecture, and refuse to stitch fragments from
	// different directories: when two directories hold the same architecture with
	// different UUIDs, that conflict is reported with both directories and UUIDs.
	cacheArchs := []string{"x86_64", "x86_64h"}
	validCaches := 0
	foundAny := false
	for _, arch := range cacheArchs {
		chosenRel, conflicts := chooseIntelSharedCache(root, arch)
		if chosenRel == "" {
			continue
		}
		foundAny = true
		if len(conflicts) > 0 {
			report.Errors = append(report.Errors, IntelInventoryError{
				Item:   "dyld_shared_cache",
				Path:   chosenRel,
				Reason: "conflicting cache groups for " + arch + " (no fragments stitched): " + strings.Join(conflicts, "; "),
			})
		}
		cache, archDetected, cacheMissing, cacheErrs := inspectSharedCache(root, chosenRel, arch)
		report.SharedCaches = append(report.SharedCaches, *cache)
		if archDetected {
			report.Architectures = append(report.Architectures, arch)
		}
		report.Missing = append(report.Missing, cacheMissing...)
		report.Errors = append(report.Errors, cacheErrs...)
		if cache.Valid {
			validCaches++
		}
	}
	if !foundAny {
		cachePaths := make([]string, 0, len(cacheArchs))
		for _, arch := range cacheArchs {
			cachePaths = append(cachePaths, intelSharedCacheDirRel+"/dyld_shared_cache_"+arch)
		}
		report.Missing = append(report.Missing, cachePaths...)
		report.Errors = append(report.Errors, IntelInventoryError{
			Item:   "dyld_shared_cache",
			Path:   intelSharedCacheDirRel,
			Reason: "no Intel shared cache found (need dyld_shared_cache_x86_64 or dyld_shared_cache_x86_64h)",
		})
	}

	report.Missing = normalizeSorted(report.Missing)
	report.Architectures = normalizeSorted(report.Architectures)
	report.Ready = len(report.Missing) == 0 && len(report.Errors) == 0 &&
		report.SystemVersion != nil && report.SystemVersion.Valid &&
		report.Dyld != nil && report.Dyld.Valid && report.Dyld.HasX86_64 &&
		validCaches > 0
	return report, nil
}

// chooseIntelSharedCache finds the first directory (in loader priority order) that
// holds dyld_shared_cache_<arch>, and reports a conflict when more than one directory
// holds that architecture with a different UUID. It never merges fragments from
// different directories: the caller inspects only the returned directory.
func chooseIntelSharedCache(root, arch string) (chosenRel string, conflicts []string) {
	type cand struct {
		rel  string
		uuid string
	}
	var cands []cand
	for _, dir := range intelSharedCacheDirCandidates {
		rel := dir + "/dyld_shared_cache_" + arch
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Stat(abs); err != nil {
			continue
		}
		if chosenRel == "" {
			chosenRel = rel
		}
		uuid := ""
		if h, _, _, _ := inspectCacheFile(abs, arch, nil); h != nil {
			uuid = h.UUID
		}
		cands = append(cands, cand{rel, uuid})
	}
	if len(cands) < 2 {
		return chosenRel, nil
	}
	distinct := map[string]bool{}
	for _, c := range cands {
		if c.uuid != "" {
			distinct[c.uuid] = true
		}
	}
	if len(distinct) < 2 {
		return chosenRel, nil // identical copies (same UUID) are not a conflict
	}
	for _, c := range cands {
		conflicts = append(conflicts, fmt.Sprintf("%s (UUID %s)", c.rel, c.uuid))
	}
	return chosenRel, conflicts
}

func normalizeSorted(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func inspectSystemVersion(root, rel string) (*IntelSystemVersion, []string, []IntelInventoryError) {
	abs := filepath.Join(root, filepath.FromSlash(rel))
	st, err := os.Stat(abs)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, []string{rel}, []IntelInventoryError{{
				Item:   "SystemVersion.plist",
				Path:   rel,
				Reason: "missing file",
			}}
		}
		return &IntelSystemVersion{Path: rel}, nil, []IntelInventoryError{{
			Item:   "SystemVersion.plist",
			Path:   rel,
			Reason: fmt.Sprintf("stat: %v", err),
		}}
	}
	if !st.Mode().IsRegular() {
		return &IntelSystemVersion{Path: rel}, nil, []IntelInventoryError{{
			Item:   "SystemVersion.plist",
			Path:   rel,
			Reason: "not a regular file",
		}}
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return &IntelSystemVersion{Path: rel}, nil, []IntelInventoryError{{
			Item:   "SystemVersion.plist",
			Path:   rel,
			Reason: fmt.Sprintf("read: %v", err),
		}}
	}
	var doc struct {
		ProductName               string `plist:"ProductName"`
		ProductVersion            string `plist:"ProductVersion"`
		ProductUserVisibleVersion string `plist:"ProductUserVisibleVersion"`
		ProductBuildVersion       string `plist:"ProductBuildVersion"`
	}
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return &IntelSystemVersion{Path: rel}, nil, []IntelInventoryError{{
			Item:   "SystemVersion.plist",
			Path:   rel,
			Reason: fmt.Sprintf("parse: %v", err),
		}}
	}
	info := &IntelSystemVersion{
		Path:        rel,
		ProductName: doc.ProductName,
		Version:     doc.ProductVersion,
		Build:       doc.ProductBuildVersion,
	}
	if info.Version == "" {
		info.Version = doc.ProductUserVisibleVersion
	}
	var errs []IntelInventoryError
	if info.Version == "" {
		errs = append(errs, IntelInventoryError{
			Item:   "SystemVersion.plist",
			Path:   rel,
			Reason: "missing ProductVersion/ProductUserVisibleVersion",
		})
	}
	if info.Build == "" {
		errs = append(errs, IntelInventoryError{
			Item:   "SystemVersion.plist",
			Path:   rel,
			Reason: "missing ProductBuildVersion",
		})
	}
	info.Valid = len(errs) == 0
	return info, nil, errs
}

// inspectDyld parses /usr/lib/dyld and requires at least one CPU_TYPE_X86_64
// slice.
func inspectDyld(abs, rel string) (*IntelMachOInfo, error) {
	info, err := inspectMachOFile(abs, rel)
	if err != nil {
		return info, err
	}
	if !info.HasX86_64 {
		archs := make([]string, 0, len(info.Slices))
		for _, sl := range info.Slices {
			archs = append(archs, sl.Architecture)
		}
		return info, fmt.Errorf("dyld has no CPU_TYPE_X86_64 slice (detected: %s)", strings.Join(archs, ", "))
	}
	return info, nil
}

// inspectMachOFile parses a thin 64-bit Mach-O or a FAT container: it validates
// every slice's bounds and header, records the slice table and reads the
// load-command dependencies of the x86_64 slice when one is present. It does
// not require x86_64; callers decide what architectures they accept.
func inspectMachOFile(abs, rel string) (*IntelMachOInfo, error) {
	f, err := os.Open(abs)
	if err != nil {
		return &IntelMachOInfo{Path: rel, Slices: []IntelMachOSlice{}}, fmt.Errorf("open: %w", err)
	}
	defer f.Close()
	return inspectOpenedMachO(f, rel)
}

// Also used by ARM64e session preflight, whose file descriptor is confined
// to an os.Root and must not be reopened by its pathname.
func inspectOpenedMachO(f *os.File, rel string) (*IntelMachOInfo, error) {
	info := &IntelMachOInfo{
		Path:   rel,
		Slices: []IntelMachOSlice{},
	}
	st, err := f.Stat()
	if err != nil {
		return info, fmt.Errorf("stat: %w", err)
	}
	if !st.Mode().IsRegular() {
		return info, fmt.Errorf("not a regular file")
	}
	size := st.Size()
	if size < 4 {
		return info, fmt.Errorf("truncated Mach-O file: %d bytes", size)
	}
	magic := make([]byte, 4)
	if _, err := f.ReadAt(magic, 0); err != nil {
		return info, fmt.Errorf("read Mach-O magic: %w", err)
	}

	var parseErr error
	switch {
	case bytes.Equal(magic, []byte{0xCA, 0xFE, 0xBA, 0xBE}):
		_, parseErr = inspectFatMachO(f, info, size, binary.BigEndian, false, "FAT_MAGIC")
	case bytes.Equal(magic, []byte{0xCA, 0xFE, 0xBA, 0xBF}):
		_, parseErr = inspectFatMachO(f, info, size, binary.BigEndian, true, "FAT_MAGIC_64")
	case bytes.Equal(magic, []byte{0xBE, 0xBA, 0xFE, 0xCA}):
		_, parseErr = inspectFatMachO(f, info, size, binary.LittleEndian, false, "FAT_CIGAM")
	case bytes.Equal(magic, []byte{0xBF, 0xBA, 0xFE, 0xCA}):
		_, parseErr = inspectFatMachO(f, info, size, binary.LittleEndian, true, "FAT_CIGAM_64")
	case bytes.Equal(magic, []byte{0xCF, 0xFA, 0xED, 0xFE}):
		_, parseErr = inspectThinMachO(f, info, size, binary.LittleEndian, 0, uint64(size), "MH_MAGIC_64")
	case bytes.Equal(magic, []byte{0xFE, 0xED, 0xFA, 0xCF}):
		_, parseErr = inspectThinMachO(f, info, size, binary.BigEndian, 0, uint64(size), "MH_CIGAM_64")
	case bytes.Equal(magic, []byte{0xCE, 0xFA, 0xED, 0xFE}), bytes.Equal(magic, []byte{0xFE, 0xED, 0xFA, 0xCE}):
		return info, fmt.Errorf("32-bit Mach-O (MH_MAGIC); need 64-bit MH_MAGIC_64")
	default:
		return info, fmt.Errorf("unsupported Mach-O magic %x", magic)
	}
	if parseErr != nil {
		return info, parseErr
	}
	if err := readMachOLoadCommands(f, info, size); err != nil {
		return info, err
	}
	return info, nil
}

// Mach-O load command numbers (public mach-o/loader.h).
const (
	intelLCLoadDylib       uint32 = 0x0000000C
	intelLCIDDylib         uint32 = 0x0000000D
	intelLCLoadWeakDylib   uint32 = 0x80000018
	intelLCRPath           uint32 = 0x8000001C
	intelLCReexportDylib   uint32 = 0x8000001F
	intelLCLazyLoadDylib   uint32 = 0x00000020
	intelLCLoadUpwardDylib uint32 = 0x80000023

	maxLoadCommands      = 4096
	maxLoadCommandsBytes = 4 << 20
	maxDylibNameLen      = 1024
)

// readMachOLoadCommands records the install name, rpaths and dylib references of
// the x86_64 slice (the first x86_64 slice for FAT files).
func readMachOLoadCommands(f *os.File, info *IntelMachOInfo, fileSize int64) error {
	var slice *IntelMachOSlice
	for i := range info.Slices {
		if info.Slices[i].CPUType == machCPUTypeX86_64 {
			slice = &info.Slices[i]
			break
		}
	}
	if slice == nil {
		return nil
	}
	if slice.Size < machoHeaderSize64 || slice.Offset > uint64(fileSize) ||
		slice.Size > uint64(fileSize)-slice.Offset {
		return fmt.Errorf("slice at offset 0x%x is out of bounds", slice.Offset)
	}
	hdr := make([]byte, machoHeaderSize64)
	if _, err := f.ReadAt(hdr, int64(slice.Offset)); err != nil {
		return fmt.Errorf("read Mach-O header: %w", err)
	}
	ncmds := binary.LittleEndian.Uint32(hdr[16:20])
	sizeofcmds := binary.LittleEndian.Uint32(hdr[20:24])
	if ncmds == 0 {
		return nil
	}
	if ncmds > maxLoadCommands {
		return fmt.Errorf("load command count %d exceeds limit %d", ncmds, maxLoadCommands)
	}
	if sizeofcmds < 8 || sizeofcmds > maxLoadCommandsBytes {
		return fmt.Errorf("load command area size %d is out of range", sizeofcmds)
	}
	if uint64(sizeofcmds) > slice.Size-machoHeaderSize64 {
		return fmt.Errorf("load commands (%d bytes) extend past the slice (%d bytes)", sizeofcmds, slice.Size)
	}
	raw := make([]byte, sizeofcmds)
	if _, err := f.ReadAt(raw, int64(slice.Offset)+machoHeaderSize64); err != nil {
		return fmt.Errorf("read load commands: %w", err)
	}
	pos := 0
	for i := uint32(0); i < ncmds; i++ {
		if pos+8 > len(raw) {
			return fmt.Errorf("load command %d is truncated", i)
		}
		cmd := binary.LittleEndian.Uint32(raw[pos : pos+4])
		cmdsize := binary.LittleEndian.Uint32(raw[pos+4 : pos+8])
		if cmdsize < 8 || pos+int(cmdsize) > len(raw) {
			return fmt.Errorf("load command %d has invalid size %d", i, cmdsize)
		}
		body := raw[pos : pos+int(cmdsize)]
		switch cmd {
		case intelLCLoadDylib, intelLCLoadWeakDylib, intelLCReexportDylib, intelLCLoadUpwardDylib, intelLCLazyLoadDylib, intelLCIDDylib:
			if cmdsize < 24 {
				return fmt.Errorf("dylib command %d is too small (%d bytes)", i, cmdsize)
			}
			name, err := machoDylibName(body, i)
			if err != nil {
				return err
			}
			if cmd == intelLCIDDylib {
				info.InstallName = name
			} else {
				info.Dependencies = append(info.Dependencies, IntelMachODylib{
					Kind: machoDylibKind(cmd),
					Name: name,
				})
			}
		case intelLCRPath:
			if cmdsize < 12 {
				return fmt.Errorf("rpath command %d is too small (%d bytes)", i, cmdsize)
			}
			name, err := machoDylibName(body, i)
			if err != nil {
				return err
			}
			info.RPaths = append(info.RPaths, name)
		}
		pos += int(cmdsize)
	}
	return nil
}

func machoDylibName(body []byte, index uint32) (string, error) {
	nameOff := binary.LittleEndian.Uint32(body[8:12])
	if nameOff < 12 || int(nameOff) >= len(body) {
		return "", fmt.Errorf("dylib command %d name offset %d is out of range", index, nameOff)
	}
	raw := body[nameOff:]
	if idx := bytes.IndexByte(raw, 0); idx >= 0 {
		raw = raw[:idx]
	}
	if len(raw) == 0 {
		return "", fmt.Errorf("dylib command %d has an empty name", index)
	}
	if len(raw) > maxDylibNameLen {
		return "", fmt.Errorf("dylib command %d name is too long (%d bytes)", index, len(raw))
	}
	name := string(raw)
	if hasControlByte(name) {
		return "", fmt.Errorf("dylib command %d name contains control characters", index)
	}
	return name, nil
}

func machoDylibKind(cmd uint32) string {
	switch cmd {
	case intelLCLoadWeakDylib:
		return "weak"
	case intelLCReexportDylib:
		return "reexport"
	case intelLCLoadUpwardDylib:
		return "upward"
	case intelLCLazyLoadDylib:
		return "lazy"
	default:
		return "load"
	}
}

func inspectThinMachO(f *os.File, info *IntelMachOInfo, size int64, bo binary.ByteOrder, offset, sliceSize uint64, magicName string) (*IntelMachOInfo, error) {
	info.Format = "thin"
	info.Magic = magicName
	if sliceSize < machoHeaderSize64 || offset > uint64(size) || sliceSize > uint64(size)-offset {
		return info, fmt.Errorf("truncated 64-bit Mach-O header in slice at offset 0x%x (%d bytes)", offset, sliceSize)
	}
	hdr := make([]byte, machoHeaderSize64)
	if _, err := f.ReadAt(hdr, int64(offset)); err != nil {
		return info, fmt.Errorf("read Mach-O header: %w", err)
	}
	cpuType := bo.Uint32(hdr[4:8])
	cpuSub := bo.Uint32(hdr[8:12])
	sl := IntelMachOSlice{
		Architecture: machoArchName(cpuType, cpuSub),
		CPUType:      cpuType,
		CPUSubtype:   cpuSub,
		Offset:       offset,
		Size:         sliceSize,
	}
	info.Slices = append(info.Slices, sl)
	info.HasX86_64 = cpuType == machCPUTypeX86_64
	return info, nil
}

func inspectFatMachO(f *os.File, info *IntelMachOInfo, size int64, bo binary.ByteOrder, fat64 bool, magicName string) (*IntelMachOInfo, error) {
	info.Format = "fat"
	info.Magic = magicName
	if size < fatHeaderSize {
		return info, fmt.Errorf("truncated FAT header")
	}
	hdr := make([]byte, fatHeaderSize)
	if _, err := f.ReadAt(hdr, 0); err != nil {
		return info, fmt.Errorf("read FAT header: %w", err)
	}
	nfat := bo.Uint32(hdr[4:8])
	if nfat == 0 {
		return info, fmt.Errorf("FAT header contains no architecture slices")
	}
	if nfat > maxFatSlices {
		return info, fmt.Errorf("FAT header declares too many slices: %d", nfat)
	}
	entrySize := uint64(fatArchSize32)
	if fat64 {
		entrySize = fatArchSize64
	}
	tableSize := uint64(nfat) * entrySize
	if tableSize > uint64(size)-fatHeaderSize {
		return info, fmt.Errorf("truncated FAT architecture table: need %d bytes past header, file is %d bytes", tableSize, size)
	}
	table := make([]byte, tableSize)
	if _, err := f.ReadAt(table, fatHeaderSize); err != nil {
		return info, fmt.Errorf("read FAT architecture table: %w", err)
	}
	for i := uint32(0); i < nfat; i++ {
		entry := table[uint64(i)*entrySize : uint64(i+1)*entrySize]
		fatCPU := bo.Uint32(entry[0:4])
		var offset, sliceSize uint64
		if fat64 {
			offset = bo.Uint64(entry[8:16])
			sliceSize = bo.Uint64(entry[16:24])
		} else {
			offset = uint64(bo.Uint32(entry[8:12]))
			sliceSize = uint64(bo.Uint32(entry[12:16]))
		}
		minOffset := uint64(fatHeaderSize) + tableSize
		if offset < minOffset {
			return info, fmt.Errorf("FAT slice %d offset 0x%x overlaps header/table", i, offset)
		}
		if sliceSize < machoHeaderSize64 {
			return info, fmt.Errorf("FAT slice %d is too small (%d bytes)", i, sliceSize)
		}
		if offset > uint64(size) || sliceSize > uint64(size)-offset {
			return info, fmt.Errorf("FAT slice %d (offset 0x%x, size 0x%x) extends past EOF (%d bytes)", i, offset, sliceSize, size)
		}
		sliceHdr := make([]byte, machoHeaderSize64)
		if _, err := f.ReadAt(sliceHdr, int64(offset)); err != nil {
			return info, fmt.Errorf("read FAT slice %d header: %w", i, err)
		}
		sliceMagic := sliceHdr[0:4]
		var sliceBO binary.ByteOrder
		switch {
		case bytes.Equal(sliceMagic, []byte{0xCF, 0xFA, 0xED, 0xFE}):
			sliceBO = binary.LittleEndian
		case bytes.Equal(sliceMagic, []byte{0xFE, 0xED, 0xFA, 0xCF}):
			sliceBO = binary.BigEndian
		default:
			return info, fmt.Errorf("FAT slice %d has invalid Mach-O 64 magic %x", i, sliceMagic)
		}
		sliceCPU := sliceBO.Uint32(sliceHdr[4:8])
		sliceSub := sliceBO.Uint32(sliceHdr[8:12])
		if sliceCPU != fatCPU {
			return info, fmt.Errorf("FAT slice %d CPU type mismatch: table has 0x%x, Mach-O header has 0x%x", i, fatCPU, sliceCPU)
		}
		info.Slices = append(info.Slices, IntelMachOSlice{
			Architecture: machoArchName(sliceCPU, sliceSub),
			CPUType:      sliceCPU,
			CPUSubtype:   sliceSub,
			Offset:       offset,
			Size:         sliceSize,
		})
		if sliceCPU == machCPUTypeX86_64 {
			info.HasX86_64 = true
		}
	}
	return info, nil
}

func machoArchName(cpuType, cpuSubtype uint32) string {
	switch cpuType {
	case machCPUTypeX86_64:
		if cpuSubtype&machCPUSubtypeMask == machCPUSubtypeX86_64H {
			return "x86_64h"
		}
		return "x86_64"
	case machCPUTypeArm64:
		if cpuSubtype&machCPUSubtypeMask == machCPUSubtypeArm64E {
			return "arm64e"
		}
		return "arm64"
	default:
		return fmt.Sprintf("cpu_0x%x", cpuType)
	}
}

type dyldCacheHeader struct {
	Magic              string
	RawMagic           [16]byte
	MappingOffset      uint32
	MappingCount       uint32
	CodeSignatureOff   uint64
	CodeSignatureSize  uint64
	RawUUID            [16]byte
	UUID               string
	CacheType          uint64
	Platform           uint32
	FormatVersion      uint8
	SharedRegionStart  uint64
	SharedRegionSize   uint64
	MaxSlide           uint64
	SubCacheArrayOff   uint32
	SubCacheArrayCount uint32
	RawSymbolFileUUID  [16]byte
	SymbolFileUUID     string
	ImagesOffset       uint32
	ImagesCount        uint32
	CacheSubType       uint32
}

func readCacheHeader(f *os.File, size int64) (*dyldCacheHeader, error) {
	if size < dyldCacheHeaderSize {
		return nil, fmt.Errorf("truncated dyld_cache_header: file is %d bytes, need at least %d", size, dyldCacheHeaderSize)
	}
	raw := make([]byte, dyldCacheHeaderSize)
	if _, err := f.ReadAt(raw, 0); err != nil {
		return nil, fmt.Errorf("read dyld_cache_header: %w", err)
	}
	h := &dyldCacheHeader{}
	copy(h.RawMagic[:], raw[:16])
	h.Magic = strings.TrimRight(string(raw[:16]), "\x00")
	h.MappingOffset = binary.LittleEndian.Uint32(raw[dyldHeaderOffsetMappingOffset : dyldHeaderOffsetMappingOffset+4])
	h.MappingCount = binary.LittleEndian.Uint32(raw[dyldHeaderOffsetMappingCount : dyldHeaderOffsetMappingCount+4])
	h.CodeSignatureOff = binary.LittleEndian.Uint64(raw[dyldHeaderOffsetCodeSigOffset : dyldHeaderOffsetCodeSigOffset+8])
	h.CodeSignatureSize = binary.LittleEndian.Uint64(raw[dyldHeaderOffsetCodeSigSize : dyldHeaderOffsetCodeSigSize+8])
	copy(h.RawUUID[:], raw[dyldHeaderOffsetUUID:dyldHeaderOffsetUUID+16])
	h.UUID = formatUUID(h.RawUUID[:])
	h.CacheType = binary.LittleEndian.Uint64(raw[dyldHeaderOffsetCacheType : dyldHeaderOffsetCacheType+8])
	h.Platform = binary.LittleEndian.Uint32(raw[dyldHeaderOffsetPlatform : dyldHeaderOffsetPlatform+4])
	h.FormatVersion = raw[dyldHeaderOffsetFormatVersion]
	h.SharedRegionStart = binary.LittleEndian.Uint64(raw[dyldHeaderOffsetSharedRegion : dyldHeaderOffsetSharedRegion+8])
	h.SharedRegionSize = binary.LittleEndian.Uint64(raw[dyldHeaderOffsetSharedRegionLen : dyldHeaderOffsetSharedRegionLen+8])
	h.MaxSlide = binary.LittleEndian.Uint64(raw[dyldHeaderOffsetMaxSlide : dyldHeaderOffsetMaxSlide+8])
	h.SubCacheArrayOff = binary.LittleEndian.Uint32(raw[dyldHeaderOffsetSubcacheArray : dyldHeaderOffsetSubcacheArray+4])
	h.SubCacheArrayCount = binary.LittleEndian.Uint32(raw[dyldHeaderOffsetSubcacheCount : dyldHeaderOffsetSubcacheCount+4])
	copy(h.RawSymbolFileUUID[:], raw[dyldHeaderOffsetSymbolFileUUID:dyldHeaderOffsetSymbolFileUUID+16])
	h.SymbolFileUUID = formatUUID(h.RawSymbolFileUUID[:])
	h.ImagesOffset = binary.LittleEndian.Uint32(raw[dyldHeaderOffsetImagesOffset : dyldHeaderOffsetImagesOffset+4])
	h.ImagesCount = binary.LittleEndian.Uint32(raw[dyldHeaderOffsetImagesCount : dyldHeaderOffsetImagesCount+4])
	h.CacheSubType = binary.LittleEndian.Uint32(raw[dyldHeaderOffsetCacheSubType : dyldHeaderOffsetCacheSubType+4])
	return h, nil
}

func validateDyldCacheMagic(h *dyldCacheHeader, wantArch string) error {
	fields := strings.Fields(strings.TrimRight(h.Magic, "\x00 "))
	if len(fields) < 2 || fields[0] != "dyld_v1" {
		return fmt.Errorf("invalid dyld cache magic %q", h.Magic)
	}
	if fields[1] != wantArch {
		return fmt.Errorf("dyld cache magic architecture %q does not match expected %q", fields[1], wantArch)
	}
	return nil
}

func validateCacheFileIntegrity(f *os.File, size int64, h *dyldCacheHeader) error {
	fileSize := uint64(size)
	if h.MappingOffset != 0 && uint64(h.MappingOffset) > fileSize {
		return fmt.Errorf("mappingOffset 0x%x extends past EOF (0x%x)", h.MappingOffset, fileSize)
	}
	if h.MappingCount > maxMappings {
		return fmt.Errorf("mappingCount %d exceeds limit %d", h.MappingCount, maxMappings)
	}
	if h.MappingCount > 0 {
		if uint64(h.MappingOffset) < dyldCacheHeaderSize {
			return fmt.Errorf("mapping table at 0x%x overlaps dyld_cache_header", h.MappingOffset)
		}
		tableSize := uint64(h.MappingCount) * dyldMappingInfoSize
		if uint64(h.MappingOffset) > fileSize || tableSize > fileSize-uint64(h.MappingOffset) {
			return fmt.Errorf("mapping table (offset 0x%x, count %d) extends past EOF (0x%x)", h.MappingOffset, h.MappingCount, fileSize)
		}
		table := make([]byte, tableSize)
		if _, err := f.ReadAt(table, int64(h.MappingOffset)); err != nil {
			return fmt.Errorf("read mapping table: %w", err)
		}
		for i := uint32(0); i < h.MappingCount; i++ {
			entry := table[uint64(i)*dyldMappingInfoSize : uint64(i+1)*dyldMappingInfoSize]
			mappingSize := binary.LittleEndian.Uint64(entry[8:16])
			fileOffset := binary.LittleEndian.Uint64(entry[16:24])
			if mappingSize == 0 {
				continue
			}
			if fileOffset > fileSize || mappingSize > fileSize-fileOffset {
				return fmt.Errorf("mapping %d (fileOffset 0x%x, size 0x%x) extends past EOF (0x%x)", i, fileOffset, mappingSize, fileSize)
			}
		}
	}
	if h.CodeSignatureOff > fileSize {
		return fmt.Errorf("codeSignatureOffset 0x%x extends past EOF (0x%x)", h.CodeSignatureOff, fileSize)
	}
	if h.CodeSignatureSize > 0 && (h.CodeSignatureOff > fileSize || h.CodeSignatureSize > fileSize-h.CodeSignatureOff) {
		return fmt.Errorf("code signature (offset 0x%x, size 0x%x) extends past EOF (0x%x)", h.CodeSignatureOff, h.CodeSignatureSize, fileSize)
	}
	return nil
}

// inspectCacheFile reads and validates one cache file header. It returns the
// parsed header whenever it was readable, even if later validation failed, so
// callers can include diagnostic fields in the report. magicOK reports whether
// the header's magic matched wantArch.
func inspectCacheFile(path, wantArch string, wantUUID *[16]byte) (h *dyldCacheHeader, size int64, magicOK bool, err error) {
	f, openErr := os.Open(path)
	if openErr != nil {
		return nil, 0, false, fmt.Errorf("open: %w", openErr)
	}
	defer f.Close()
	st, statErr := f.Stat()
	if statErr != nil {
		return nil, 0, false, fmt.Errorf("stat: %w", statErr)
	}
	if !st.Mode().IsRegular() {
		return nil, 0, false, fmt.Errorf("not a regular file")
	}
	size = st.Size()
	h, err = readCacheHeader(f, size)
	if err != nil {
		return nil, size, false, err
	}
	if err := validateDyldCacheMagic(h, wantArch); err != nil {
		return h, size, false, err
	}
	magicOK = true
	if wantUUID != nil && !bytes.Equal(h.RawUUID[:], wantUUID[:]) {
		return h, size, magicOK, fmt.Errorf("UUID mismatch: header has %s, expected %s", h.UUID, formatUUID(wantUUID[:]))
	}
	if err := validateCacheFileIntegrity(f, size, h); err != nil {
		return h, size, magicOK, err
	}
	return h, size, magicOK, nil
}

func inspectSharedCache(root, relMain, arch string) (info *IntelSharedCache, archDetected bool, missing []string, errs []IntelInventoryError) {
	info = &IntelSharedCache{
		Architecture: arch,
		Path:         relMain,
		Subcaches:    []IntelSubcache{},
	}
	missing = []string{}
	errs = []IntelInventoryError{}
	absMain := filepath.Join(root, filepath.FromSlash(relMain))

	h, size, magicOK, err := inspectCacheFile(absMain, arch, nil)
	archDetected = magicOK
	if h != nil {
		applyCacheHeader(info, h)
	}
	if err != nil {
		errs = append(errs, IntelInventoryError{
			Item:   "dyld_shared_cache",
			Path:   relMain,
			Reason: err.Error(),
		})
		return info, archDetected, missing, errs
	}

	ok := true
	fail := func(item, path, reason string) {
		ok = false
		errs = append(errs, IntelInventoryError{Item: item, Path: path, Reason: reason})
	}

	if h.SubCacheArrayCount > maxSubcaches {
		fail("dyld_shared_cache", relMain, fmt.Sprintf("subCacheArrayCount %d exceeds limit %d", h.SubCacheArrayCount, maxSubcaches))
	} else if h.SubCacheArrayCount > 0 {
		if h.MappingOffset <= dyldHeaderOffsetCacheSubType {
			fail("dyld_shared_cache", relMain, "subcache entries use legacy layout without fileSuffix")
		} else if uint64(h.SubCacheArrayOff) < dyldCacheHeaderSize {
			fail("dyld_shared_cache", relMain, fmt.Sprintf("subCacheArrayOffset 0x%x overlaps dyld_cache_header", h.SubCacheArrayOff))
		} else if uint64(h.SubCacheArrayOff) > uint64(size) ||
			uint64(h.SubCacheArrayCount)*dyldSubcacheEntrySize > uint64(size)-uint64(h.SubCacheArrayOff) {
			fail("dyld_shared_cache", relMain, fmt.Sprintf("subcache array (offset 0x%x, count %d) extends past EOF (%d)", h.SubCacheArrayOff, h.SubCacheArrayCount, size))
		} else {
			f, openErr := os.Open(absMain)
			if openErr != nil {
				fail("dyld_shared_cache", relMain, fmt.Sprintf("open for subcache array: %v", openErr))
			} else {
				rawArray := make([]byte, uint64(h.SubCacheArrayCount)*dyldSubcacheEntrySize)
				_, readErr := f.ReadAt(rawArray, int64(h.SubCacheArrayOff))
				f.Close()
				if readErr != nil && readErr != io.EOF {
					fail("dyld_shared_cache", relMain, fmt.Sprintf("read subcache array: %v", readErr))
				} else if readErr == io.EOF {
					fail("dyld_shared_cache", relMain, "read subcache array: unexpected EOF")
				} else {
					missing, errs = inspectSubcaches(info, root, relMain, arch, h, rawArray, missing, errs)
					if len(errs) > 0 {
						ok = false
					}
				}
			}
		}
	}

	// The symbol file is declared separately by symbolFileUUID. In modern
	// split caches it normally appears as a ".symbols" subcache entry; if it
	// is not listed there, verify the conventional companion file directly.
	if !isZeroUUID(h.RawSymbolFileUUID) {
		covered := false
		symbolsSuffixUUIDMismatch := false
		for _, sc := range info.Subcaches {
			if sc.Suffix == ".symbols" {
				if sc.UUID != h.SymbolFileUUID {
					symbolsSuffixUUIDMismatch = true
				} else {
					covered = true
				}
			}
			if sc.UUID == h.SymbolFileUUID {
				covered = true
			}
		}
		if symbolsSuffixUUIDMismatch && !covered {
			fail("dyld_shared_cache_symbols", relMain+".symbols", fmt.Sprintf("symbolFileUUID %s does not match .symbols subcache UUID", h.SymbolFileUUID))
		}
		if !covered && !symbolsSuffixUUIDMismatch {
			symbolsRel := relMain + ".symbols"
			absSymbols := filepath.Join(root, filepath.FromSlash(symbolsRel))
			sub := IntelSubcache{
				Suffix: ".symbols",
				Path:   symbolsRel,
				UUID:   h.SymbolFileUUID,
				Valid:  false,
			}
			if _, statErr := os.Stat(absSymbols); statErr != nil {
				if errors.Is(statErr, fs.ErrNotExist) {
					missing = append(missing, symbolsRel)
					fail("dyld_shared_cache_symbols", symbolsRel, "symbolFileUUID is set but symbols subcache file is missing")
				} else {
					fail("dyld_shared_cache_symbols", symbolsRel, fmt.Sprintf("stat: %v", statErr))
				}
			} else {
				sh, sz, _, shErr := inspectCacheFile(absSymbols, arch, &h.RawSymbolFileUUID)
				if sh != nil {
					sub.Magic = sh.Magic
				}
				if sz > 0 {
					sub.Size = sz
				}
				if shErr != nil {
					fail("dyld_shared_cache_symbols", symbolsRel, shErr.Error())
				} else {
					sub.Valid = true
				}
			}
			info.Subcaches = append(info.Subcaches, sub)
		}
	}

	info.Valid = ok
	return info, archDetected, missing, errs
}

func applyCacheHeader(info *IntelSharedCache, h *dyldCacheHeader) {
	info.Magic = h.Magic
	info.UUID = h.UUID
	if !isZeroUUID(h.RawSymbolFileUUID) {
		info.SymbolFileUUID = h.SymbolFileUUID
	}
	info.FormatVersion = h.FormatVersion
	info.CacheType = h.CacheType
	info.Platform = h.Platform
	info.SharedRegionStart = h.SharedRegionStart
	info.SharedRegionSize = h.SharedRegionSize
	info.MaxSlide = h.MaxSlide
}

func inspectSubcaches(info *IntelSharedCache, root, relMain, arch string, h *dyldCacheHeader, rawArray []byte, missing []string, errs []IntelInventoryError) ([]string, []IntelInventoryError) {
	seenSuffix := map[string]bool{}
	for i := uint32(0); i < h.SubCacheArrayCount; i++ {
		off := uint64(i) * dyldSubcacheEntrySize
		entry := rawArray[off : off+dyldSubcacheEntrySize]
		var rawUUID [16]byte
		copy(rawUUID[:], entry[:16])
		uuidStr := formatUUID(rawUUID[:])
		vmOffset := binary.LittleEndian.Uint64(entry[16:24])
		suffixRaw := entry[24:56]
		suffix, suffixErr := parseSubcacheSuffix(suffixRaw)
		sub := IntelSubcache{
			Suffix:   suffix,
			UUID:     uuidStr,
			VMOffset: vmOffset,
			Valid:    false,
		}
		if suffixErr != nil {
			info.Subcaches = append(info.Subcaches, sub)
			errs = append(errs, IntelInventoryError{
				Item:   "dyld_shared_cache_subcache",
				Path:   relMain,
				Reason: fmt.Sprintf("subcache entry %d: %v", i, suffixErr),
			})
			continue
		}
		if seenSuffix[suffix] {
			info.Subcaches = append(info.Subcaches, sub)
			errs = append(errs, IntelInventoryError{
				Item:   "dyld_shared_cache_subcache",
				Path:   relMain,
				Reason: fmt.Sprintf("subcache entry %d duplicates suffix %q", i, suffix),
			})
			continue
		}
		seenSuffix[suffix] = true

		subRel := relMain + suffix
		sub.Path = subRel
		absSub := filepath.Join(root, filepath.FromSlash(subRel))
		if _, statErr := os.Stat(absSub); statErr != nil {
			info.Subcaches = append(info.Subcaches, sub)
			if errors.Is(statErr, fs.ErrNotExist) {
				missing = append(missing, subRel)
				errs = append(errs, IntelInventoryError{
					Item:   "dyld_shared_cache_subcache",
					Path:   subRel,
					Reason: "declared subcache file is missing",
				})
			} else {
				errs = append(errs, IntelInventoryError{
					Item:   "dyld_shared_cache_subcache",
					Path:   subRel,
					Reason: fmt.Sprintf("stat: %v", statErr),
				})
			}
			continue
		}
		sh, size, _, subErr := inspectCacheFile(absSub, arch, &rawUUID)
		if sh != nil {
			sub.Magic = sh.Magic
		}
		if size > 0 {
			sub.Size = size
		}
		if subErr != nil {
			errs = append(errs, IntelInventoryError{
				Item:   "dyld_shared_cache_subcache",
				Path:   subRel,
				Reason: subErr.Error(),
			})
		} else {
			sub.Valid = true
		}
		info.Subcaches = append(info.Subcaches, sub)
	}
	return missing, errs
}

func parseSubcacheSuffix(raw []byte) (string, error) {
	n := len(raw)
	for i, b := range raw {
		if b == 0 {
			n = i
			break
		}
	}
	s := string(raw[:n])
	if len(s) < 2 || len(s) > 32 || s[0] != '.' || strings.Contains(s, "..") {
		return s, fmt.Errorf("invalid subcache fileSuffix %q", s)
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return s, fmt.Errorf("invalid subcache fileSuffix %q", s)
		}
	}
	return s, nil
}

func formatUUID(raw []byte) string {
	if len(raw) != 16 {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

func isZeroUUID(raw [16]byte) bool {
	for _, b := range raw {
		if b != 0 {
			return false
		}
	}
	return true
}
