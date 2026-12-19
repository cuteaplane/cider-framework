// SPDX-License-Identifier: GPL-3.0-or-later

package main

// Phase 2 task B: per-profile inventory of an Intel macOS root.
//
// InspectIntelMaterials answers "is this root an Intel system volume at all?".
// This file answers the narrower question each Phase 2 development line asks:
// can this root supply the cli, launchd services, display or audio materials?
// A profile separates required components from optional diagnostic tools, so a
// missing /usr/bin/launchctl or /usr/bin/afplay never marks a profile unusable
// when the project supplies its own client. Everything here is read-only: files
// are opened O_RDONLY, nothing is created or modified under the inspected root.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// IntelProfile names one Phase 2 material profile.
type IntelProfile string

const (
	IntelProfileCLI      IntelProfile = "cli"
	IntelProfileServices IntelProfile = "services"
	IntelProfileDisplay  IntelProfile = "display"
	IntelProfileAudio    IntelProfile = "audio"
)

var intelProfileOrder = []IntelProfile{
	IntelProfileCLI,
	IntelProfileServices,
	IntelProfileDisplay,
	IntelProfileAudio,
}

// IntelProfiles returns the supported profiles in report order.
func IntelProfiles() []IntelProfile { return slices.Clone(intelProfileOrder) }

// ParseIntelProfile accepts a profile name ("all" is handled by callers).
func ParseIntelProfile(s string) (IntelProfile, error) {
	p := IntelProfile(strings.ToLower(strings.TrimSpace(s)))
	if slices.Contains(intelProfileOrder, p) {
		return p, nil
	}
	return "", fmt.Errorf("unknown intel profile %q (want cli, services, display or audio)", s)
}

// IntelItemKind describes what a profile item must be.
type IntelItemKind string

const (
	IntelItemExecutable IntelItemKind = "executable"
	IntelItemDylib      IntelItemKind = "dylib"
	IntelItemDirectory  IntelItemKind = "directory"
	IntelItemData       IntelItemKind = "data"
	// IntelItemCacheImage is satisfied by a dyld shared-cache image, not by a
	// file on disk. Modern system frameworks (IOKit, SkyLight, CoreAudio) only
	// exist inside the cache.
	IntelItemCacheImage IntelItemKind = "cache_image"
)

// IntelProfileItem is one component a profile needs.
type IntelProfileItem struct {
	Name string
	Kind IntelItemKind
	// Paths are root-relative candidates; the first one that exists wins.
	Paths      []string
	Optional   bool
	Diagnostic bool
	// SelfBuilt names the project component that can replace this item when the
	// caller reports it (see IntelProfileOptions.SelfBuilt).
	SelfBuilt string
	// Archs lists accepted Mach-O slice architectures. Empty means x86_64 and
	// x86_64h.
	Archs []string
}

// IntelProfileSpec is the static requirement table for one profile.
type IntelProfileSpec struct {
	Profile             IntelProfile
	Summary             string
	RequiresSharedCache bool
	Required            []IntelProfileItem
	Optional            []IntelProfileItem
}

var intelDefaultArchs = []string{"x86_64", "x86_64h"}

// IntelProfileSpecFor returns the requirement table for profile.
func IntelProfileSpecFor(profile IntelProfile) (IntelProfileSpec, bool) {
	for _, spec := range intelProfileSpecs {
		if spec.Profile == profile {
			return spec, true
		}
	}
	return IntelProfileSpec{}, false
}

var intelProfileSpecs = []IntelProfileSpec{
	{
		Profile:             IntelProfileCLI,
		Summary:             "dyld + shell command line boot (cider --boot-mode cli)",
		RequiresSharedCache: true,
		Required: []IntelProfileItem{
			{Name: "shell", Kind: IntelItemExecutable, Paths: []string{"/bin/sh"}},
			{Name: "dyld", Kind: IntelItemExecutable, Paths: []string{"/usr/lib/dyld"}},
			{Name: "libsystem_kernel", Kind: IntelItemDylib, Paths: []string{"/usr/lib/system/libsystem_kernel.dylib"}},
			{Name: "libsystem_platform", Kind: IntelItemDylib, Paths: []string{"/usr/lib/system/libsystem_platform.dylib"}},
			{Name: "libsystem_pthread", Kind: IntelItemDylib, Paths: []string{"/usr/lib/system/libsystem_pthread.dylib"}},
			{Name: "libSystem", Kind: IntelItemCacheImage, Paths: []string{"/usr/lib/libSystem.B.dylib"}},
			{Name: "libobjc", Kind: IntelItemCacheImage, Paths: []string{"/usr/lib/libobjc.A.dylib"}},
		},
		Optional: []IntelProfileItem{
			{Name: "bash", Kind: IntelItemExecutable, Paths: []string{"/bin/bash"}, Optional: true},
			{Name: "cat", Kind: IntelItemExecutable, Paths: []string{"/bin/cat"}, Optional: true},
			{Name: "uname", Kind: IntelItemExecutable, Paths: []string{"/usr/bin/uname"}, Optional: true},
			{Name: "launchctl", Kind: IntelItemExecutable, Paths: []string{"/bin/launchctl", "/usr/bin/launchctl"}, Optional: true, Diagnostic: true},
		},
	},
	{
		Profile:             IntelProfileServices,
		Summary:             "launchd PID 1 with xpcproxy and Mach/XPC jobs",
		RequiresSharedCache: true,
		Required: []IntelProfileItem{
			{Name: "launchd", Kind: IntelItemExecutable, Paths: []string{"/sbin/launchd"}},
			{Name: "xpcproxy", Kind: IntelItemExecutable, Paths: []string{"/usr/libexec/xpcproxy"}},
			{Name: "launchdaemons_dir", Kind: IntelItemDirectory, Paths: []string{"/System/Library/LaunchDaemons"}},
			// The launchd job database is what PID 1 actually consumes. It is not a
			// fixed file named after any one job: the authoritative at-boot form is
			// the binary cache System/Library/xpc/launchd.plist, cross-checked below
			// against the on-disk XML plists in LaunchDaemons/LaunchAgents. Requiring
			// e.g. LaunchDaemons/com.apple.launchd.plist would falsely fail every
			// real build that has no such file, so the item below only requires the
			// cache to exist as a regular file; inspectIntelServicesDB decides whether
			// the database is complete and consistent.
			{Name: "launchd_cache", Kind: IntelItemData, Paths: []string{"/System/Library/xpc/launchd.plist"}},
			{Name: "libxpc", Kind: IntelItemCacheImage, Paths: []string{"/usr/lib/system/libxpc.dylib"}},
			{Name: "liblaunch", Kind: IntelItemCacheImage, Paths: []string{"/usr/lib/system/liblaunch.dylib"}},
			{Name: "libdispatch", Kind: IntelItemCacheImage, Paths: []string{"/usr/lib/system/libdispatch.dylib"}},
			// com.apple.hidd serves com.apple.hidpreferenceshelper. WindowServer
			// (through HIDPreferences.framework) and other HID clients block on it;
			// the daemon binary is not in the dyld cache or a minimal /usr/libexec.
			{Name: "hidd", Kind: IntelItemExecutable, Paths: []string{"/usr/libexec/hidd"}},
			// securityd loads its CSSM/CSP module from the Security.framework
			// Resources (cssm.mdsinfo / mdsDirectory.db); the framework dylib is in
			// the shared cache but these on-disk Resources are not. Without them
			// CSSM_ModuleLoad fails and securityd aborts (host SIGILL).
			{Name: "security_framework", Kind: IntelItemDirectory, Paths: []string{"/System/Library/Frameworks/Security.framework"}},
			{Name: "cssm_mdsinfo", Kind: IntelItemData, Paths: []string{"/System/Library/Frameworks/Security.framework/Versions/A/Resources/cssm.mdsinfo"}},
			// CFBundle's Apple-localizations path (a bundle Info.plist with
			// _CFBundleUseAppleLocalizations, as in systemstatusd and opendirectoryd)
			// calls CFBundleCreate on CoreFoundation.framework and does not tolerate a
			// NULL result: without the on-disk Resources/Info.plist the daemon crashes
			// in __CFGetNonObjCTypeID. The dylib itself comes from the shared cache.
			{Name: "corefoundation_framework", Kind: IntelItemDirectory, Paths: []string{"/System/Library/Frameworks/CoreFoundation.framework"}},
			{Name: "corefoundation_info_plist", Kind: IntelItemData, Paths: []string{"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/Resources/Info.plist"}},
			// WindowServer and CoreServicesInternal block in DiskArbitration's
			// mach_msg lookup waiting for com.apple.diskarbitrationd; launchd
			// cannot spawn the daemon without the binary, so WindowServer never
			// reaches its windowserver check-in. The framework dylib resolves
			// from the shared cache, the Resources/Info.plist is on disk.
			{Name: "diskarbitrationd", Kind: IntelItemExecutable, Paths: []string{"/usr/libexec/diskarbitrationd"}},
			{Name: "diskarbitration_framework", Kind: IntelItemDirectory, Paths: []string{"/System/Library/Frameworks/DiskArbitration.framework"}},
			{Name: "diskarbitration_info_plist", Kind: IntelItemData, Paths: []string{"/System/Library/Frameworks/DiskArbitration.framework/Versions/A/Resources/Info.plist"}},
			// ICU data. opendirectoryd and other CF users build date/number
			// formatters; without icudt76l.dat CoreFoundation faults in
			// _CFDateFormatterSetFormat/__CreateCFDateFormatter (and
			// __CFGetNonObjCTypeID(NULL)), crashing opendirectoryd and stalling
			// WindowServer's synchronous directory-service queries.
			{Name: "icu_data_dir", Kind: IntelItemDirectory, Paths: []string{"/usr/share/icu"}},
			{Name: "icu_dat", Kind: IntelItemData, Paths: []string{"/usr/share/icu/icudt76l.dat"}},
			{Name: "icu_tzformat", Kind: IntelItemData, Paths: []string{"/usr/share/icu/icutzformat.txt"}},
			// opendirectoryd's local node answers getpwuid/getgrgid from the dslocal
			// Default records; system daemons (secinitd _screensaver 203, _coreaudiod,
			// _locationd, ...) need the stock set, not just a handful of entries.
			{Name: "dslocal_users_dir", Kind: IntelItemDirectory, Paths: []string{"/private/var/db/dslocal/nodes/Default/users"}},
			{Name: "dslocal_groups_dir", Kind: IntelItemDirectory, Paths: []string{"/private/var/db/dslocal/nodes/Default/groups"}},
		},
		Optional: []IntelProfileItem{
			{Name: "launchctl", Kind: IntelItemExecutable, Paths: []string{"/bin/launchctl", "/usr/bin/launchctl"}, Optional: true, Diagnostic: true},
			{Name: "xpcroleaccountd", Kind: IntelItemExecutable, Paths: []string{"/usr/libexec/xpcroleaccountd"}, Optional: true},
		},
	},
	{
		Profile:             IntelProfileDisplay,
		Summary:             "WindowServer/SkyLight with IOKit and IOSurface",
		RequiresSharedCache: true,
		Required: []IntelProfileItem{
			{Name: "windowserver", Kind: IntelItemExecutable, Paths: []string{
				"/System/Library/CoreServices/WindowServer",
				"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
			}},
			{Name: "iokit", Kind: IntelItemCacheImage, Paths: []string{"/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"}},
			{Name: "skylight", Kind: IntelItemCacheImage, Paths: []string{"/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight"}},
			{Name: "iosurface", Kind: IntelItemCacheImage, Paths: []string{"/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface"}},
			{Name: "coregraphics", Kind: IntelItemCacheImage, Paths: []string{"/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics"}},
			// WindowServer resolves its own identity through libinfo/opendirectoryd
			// (getpwuid) during startup. opendirectoryd loads the local node from
			// this public configuration and module tree; without it the first
			// lookup crashes the daemon before any frame is produced.
			{Name: "opendirectory_dir", Kind: IntelItemDirectory, Paths: []string{"/System/Library/OpenDirectory"}},
			// Desktop sessions also run securityd; it needs Security.framework's
			// CSSM Resources (cssm.mdsinfo / mdsDirectory.db) or it aborts with
			// host SIGILL. The framework dylib resolves from the cache, the
			// Resources are on disk.
			{Name: "security_framework", Kind: IntelItemDirectory, Paths: []string{"/System/Library/Frameworks/Security.framework"}},
			{Name: "cssm_mdsinfo", Kind: IntelItemData, Paths: []string{"/System/Library/Frameworks/Security.framework/Versions/A/Resources/cssm.mdsinfo"}},
			// CFBundle's Apple-localizations path (a bundle Info.plist with
			// _CFBundleUseAppleLocalizations, as in systemstatusd and opendirectoryd)
			// calls CFBundleCreate on CoreFoundation.framework and does not tolerate a
			// NULL result: without the on-disk Resources/Info.plist the daemon crashes
			// in __CFGetNonObjCTypeID. The dylib itself comes from the shared cache.
			{Name: "corefoundation_framework", Kind: IntelItemDirectory, Paths: []string{"/System/Library/Frameworks/CoreFoundation.framework"}},
			{Name: "corefoundation_info_plist", Kind: IntelItemData, Paths: []string{"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/Resources/Info.plist"}},
			// WindowServer and CoreServicesInternal block in DiskArbitration's
			// mach_msg lookup waiting for com.apple.diskarbitrationd; launchd
			// cannot spawn the daemon without the binary, so WindowServer never
			// reaches its windowserver check-in. The framework dylib resolves
			// from the shared cache, the Resources/Info.plist is on disk.
			{Name: "diskarbitrationd", Kind: IntelItemExecutable, Paths: []string{"/usr/libexec/diskarbitrationd"}},
			{Name: "diskarbitration_framework", Kind: IntelItemDirectory, Paths: []string{"/System/Library/Frameworks/DiskArbitration.framework"}},
			{Name: "diskarbitration_info_plist", Kind: IntelItemData, Paths: []string{"/System/Library/Frameworks/DiskArbitration.framework/Versions/A/Resources/Info.plist"}},
			// ICU data. opendirectoryd and other CF users build date/number
			// formatters; without icudt76l.dat CoreFoundation faults in
			// _CFDateFormatterSetFormat/__CreateCFDateFormatter (and
			// __CFGetNonObjCTypeID(NULL)), crashing opendirectoryd and stalling
			// WindowServer's synchronous directory-service queries.
			{Name: "icu_data_dir", Kind: IntelItemDirectory, Paths: []string{"/usr/share/icu"}},
			{Name: "icu_dat", Kind: IntelItemData, Paths: []string{"/usr/share/icu/icudt76l.dat"}},
			{Name: "icu_tzformat", Kind: IntelItemData, Paths: []string{"/usr/share/icu/icutzformat.txt"}},
			// opendirectoryd's local node answers getpwuid/getgrgid from the dslocal
			// Default records; system daemons (secinitd _screensaver 203, _coreaudiod,
			// _locationd, ...) need the stock set, not just a handful of entries.
			{Name: "dslocal_users_dir", Kind: IntelItemDirectory, Paths: []string{"/private/var/db/dslocal/nodes/Default/users"}},
			{Name: "dslocal_groups_dir", Kind: IntelItemDirectory, Paths: []string{"/private/var/db/dslocal/nodes/Default/groups"}},
			// WindowServer's HIDPreferences client blocks on com.apple.hidd
			// (MachService com.apple.hidpreferenceshelper) before it opens the
			// framebuffer; the daemon runs as _hidd (uid 261).
			{Name: "hidd", Kind: IntelItemExecutable, Paths: []string{"/usr/libexec/hidd"}},
		},
		Optional: []IntelProfileItem{
			{Name: "loginwindow", Kind: IntelItemExecutable, Paths: []string{"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"}, Optional: true},
			{Name: "screencapture", Kind: IntelItemExecutable, Paths: []string{"/usr/bin/screencapture"}, Optional: true, Diagnostic: true},
		},
	},
	{
		Profile:             IntelProfileAudio,
		Summary:             "coreaudiod with the HAL plug-in directory",
		RequiresSharedCache: true,
		Required: []IntelProfileItem{
			{Name: "coreaudiod", Kind: IntelItemExecutable, Paths: []string{
				"/usr/sbin/coreaudiod",
				"/System/Library/CoreServices/coreaudiod",
			}},
			{Name: "hal_plugins_dir", Kind: IntelItemDirectory, Paths: []string{"/System/Library/Audio/Plug-Ins/HAL"},
				SelfBuilt: "IDroidAudio HAL plug-in (guest/audio)"},
			{Name: "coreaudio", Kind: IntelItemCacheImage, Paths: []string{"/System/Library/Frameworks/CoreAudio.framework/Versions/A/CoreAudio"}},
			{Name: "audiotoolbox", Kind: IntelItemCacheImage, Paths: []string{"/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox"}},
		},
		Optional: []IntelProfileItem{
			{Name: "afplay", Kind: IntelItemExecutable, Paths: []string{"/usr/bin/afplay"}, Optional: true, Diagnostic: true},
			{Name: "say", Kind: IntelItemExecutable, Paths: []string{"/usr/bin/say"}, Optional: true, Diagnostic: true},
		},
	},
}

// IntelMachODylib is one load-command dependency reference.
type IntelMachODylib struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// IntelCacheImageSource describes the image list read from one cache file.
type IntelCacheImageSource struct {
	Architecture string `json:"architecture"`
	Path         string `json:"path"`
	Valid        bool   `json:"valid"`
	Images       int    `json:"images"`
	Error        string `json:"error,omitempty"`
}

// IntelItemReport is the outcome for one profile item.
type IntelItemReport struct {
	Name        string          `json:"name"`
	Kind        IntelItemKind   `json:"kind"`
	Required    bool            `json:"required"`
	Diagnostic  bool            `json:"diagnostic,omitempty"`
	Path        string          `json:"path,omitempty"`
	Candidates  []string        `json:"candidates"`
	Present     bool            `json:"present"`
	Valid       bool            `json:"valid"`
	Missing     bool            `json:"missing"`
	Archs       []string        `json:"archs,omitempty"`
	MachO       *IntelMachOInfo `json:"macho,omitempty"`
	Size        int64           `json:"size,omitempty"`
	SatisfiedBy string          `json:"satisfied_by,omitempty"`
	SelfBuilt   string          `json:"self_built_alternative,omitempty"`
	Reason      string          `json:"reason,omitempty"`
}

// IntelUnresolvedDependency is a dylib a profile binary loads that exists
// neither in the root nor in any dyld shared-cache image list.
type IntelUnresolvedDependency struct {
	Owner      string `json:"owner"`
	OwnerPath  string `json:"owner_path"`
	Dependency string `json:"dependency"`
	Required   bool   `json:"required"`
	Reason     string `json:"reason"`
}

// IntelSymlinkIssue records a symlink met while resolving profile paths.
// Absolute links that resolve inside the root are normal on macOS and only
// informational; links that escape the root are dangerous.
type IntelSymlinkIssue struct {
	Path      string `json:"path"`
	Target    string `json:"target"`
	Resolved  string `json:"resolved,omitempty"`
	Dangerous bool   `json:"dangerous"`
	Reason    string `json:"reason"`
}

// IntelProfileOptions tunes one profile inspection.
type IntelProfileOptions struct {
	// ExpectedBuild, when set, must equal ProductBuildVersion.
	ExpectedBuild string
	// SelfBuilt lists item names the project supplies itself (for example a
	// probe that replaces WindowServer or our HAL plug-in).
	SelfBuilt []string
}

// IntelProfileReport is the structured result for one profile.
type IntelProfileReport struct {
	Profile       IntelProfile        `json:"profile"`
	Summary       string              `json:"summary"`
	Root          string              `json:"root"`
	Ready         bool                `json:"ready"`
	Version       string              `json:"version,omitempty"`
	Build         string              `json:"build,omitempty"`
	SystemVersion *IntelSystemVersion `json:"system_version,omitempty"`
	SharedCaches  []IntelSharedCache  `json:"shared_caches"`

	CacheImageCount   int                     `json:"cache_image_count"`
	CacheImageSources []IntelCacheImageSource `json:"cache_image_sources"`

	Items           []IntelItemReport           `json:"items"`
	Missing         []string                    `json:"missing"`
	OptionalMissing []string                    `json:"optional_missing"`
	Unresolved      []IntelUnresolvedDependency `json:"unresolved_dependencies"`
	Symlinks        []IntelSymlinkIssue         `json:"symlinks"`
	Errors          []IntelInventoryError       `json:"errors"`
	// ServicesJobs is the launchd job database reconciliation the services
	// profile runs. It distils the binary cache and the on-disk plists into one
	// verdict; nil for other profiles.
	ServicesJobs *IntelServicesDBReport `json:"services_jobs,omitempty"`
}

// IntelProfileSetReport bundles every requested profile.
type IntelProfileSetReport struct {
	Root     string               `json:"root"`
	Ready    bool                 `json:"ready"`
	Profiles []IntelProfileReport `json:"profiles"`
}

// InspectIntelProfile checks one profile against root. It returns an error only
// when root itself is unusable; material gaps are reported in the result.
func InspectIntelProfile(root string, profile IntelProfile, opts IntelProfileOptions) (*IntelProfileReport, error) {
	spec, ok := IntelProfileSpecFor(profile)
	if !ok {
		return nil, fmt.Errorf("intel inventory: unknown profile %q", profile)
	}
	base, err := InspectIntelMaterials(root)
	if err != nil {
		return nil, err
	}

	rep := &IntelProfileReport{
		Profile:           spec.Profile,
		Summary:           spec.Summary,
		Root:              base.Root,
		SystemVersion:     base.SystemVersion,
		SharedCaches:      base.SharedCaches,
		CacheImageSources: []IntelCacheImageSource{},
		Items:             []IntelItemReport{},
		Missing:           []string{},
		OptionalMissing:   []string{},
		Unresolved:        []IntelUnresolvedDependency{},
		Symlinks:          []IntelSymlinkIssue{},
		Errors:            []IntelInventoryError{},
	}
	if base.SystemVersion != nil {
		rep.Version = base.SystemVersion.Version
		rep.Build = base.SystemVersion.Build
	}

	ready := true
	fail := func(item, rel, reason string) {
		ready = false
		rep.Errors = append(rep.Errors, IntelInventoryError{Item: item, Path: rel, Reason: reason})
	}

	// Base materials every profile needs: a build number, an Intel dyld and at
	// least one complete Intel shared cache.
	if base.SystemVersion == nil || !base.SystemVersion.Valid {
		fail("SystemVersion.plist", intelSystemVersionRel, "system build number is unavailable")
	}
	if opts.ExpectedBuild != "" {
		switch {
		case rep.Build == "":
			fail("system_build", intelSystemVersionRel,
				fmt.Sprintf("cannot verify expected build %s: root has no ProductBuildVersion", opts.ExpectedBuild))
		case rep.Build != opts.ExpectedBuild:
			fail("system_build", intelSystemVersionRel,
				fmt.Sprintf("build mismatch: root is %s, expected %s", rep.Build, opts.ExpectedBuild))
		}
	}
	if base.Dyld == nil {
		fail("dyld", intelDyldRel, "missing file")
	} else if !base.Dyld.Valid {
		fail("dyld", intelDyldRel, "dyld is not a usable 64-bit Mach-O")
	} else if !base.Dyld.HasX86_64 {
		fail("dyld", intelDyldRel, "dyld has no x86_64 slice")
	}
	validCaches := 0
	for _, c := range base.SharedCaches {
		if c.Valid {
			validCaches++
		}
	}
	if spec.RequiresSharedCache && validCaches == 0 {
		fail("dyld_shared_cache", intelSharedCacheDirRel, "no usable Intel dyld shared cache")
	}
	for _, e := range base.Errors {
		if e.Item == "SystemVersion.plist" {
			continue // already covered above
		}
		rep.Errors = append(rep.Errors, e)
		if strings.HasPrefix(e.Item, "dyld") {
			ready = false
		}
	}
	rep.Missing = append(rep.Missing, base.Missing...)

	// Cache image lists drive cache_image items and dependency resolution.
	cacheImages, sources, indexErrs := intelCacheImageIndex(root, base.SharedCaches)
	rep.CacheImageCount = len(cacheImages)
	rep.CacheImageSources = sources
	if len(indexErrs) > 0 {
		ready = false
		rep.Errors = append(rep.Errors, indexErrs...)
	}

	selfBuilt := map[string]bool{}
	for _, name := range opts.SelfBuilt {
		selfBuilt[strings.TrimSpace(name)] = true
	}

	inspect := func(item IntelProfileItem) IntelItemReport {
		r := inspectProfileItem(root, item, cacheImages)
		if item.SelfBuilt != "" {
			r.SelfBuilt = item.SelfBuilt
		}
		if item.SelfBuilt != "" && selfBuilt[item.Name] {
			r.Valid = true
			r.Missing = false
			r.SatisfiedBy = item.SelfBuilt
			r.Reason = ""
		}
		switch {
		case r.Valid:
		case r.Missing:
			if item.Optional {
				rep.OptionalMissing = append(rep.OptionalMissing, r.Candidates...)
			} else {
				ready = false
				rep.Missing = append(rep.Missing, r.Candidates...)
			}
		default:
			// Present but unusable: wrong architecture, truncated header, wrong
			// file type or an escaping symlink. Keep it out of Missing so the
			// two lists stay distinct.
			if !item.Optional {
				ready = false
			}
			rep.Errors = append(rep.Errors, IntelInventoryError{Item: item.Name, Path: r.Path, Reason: r.Reason})
		}
		if r.Valid && r.MachO != nil {
			for _, dep := range r.MachO.Dependencies {
				if _, ok := resolveIntelDependency(root, r.Path, dep.Name, r.MachO.RPaths, cacheImages); ok {
					continue
				}
				rep.Unresolved = append(rep.Unresolved, IntelUnresolvedDependency{
					Owner:      item.Name,
					OwnerPath:  r.Path,
					Dependency: dep.Name,
					Required:   !item.Optional,
					Reason:     "not present in root and not listed in any dyld shared cache",
				})
				if !item.Optional {
					ready = false
				}
			}
		}
		return r
	}

	for _, item := range spec.Required {
		rep.Items = append(rep.Items, inspect(item))
	}
	for _, item := range spec.Optional {
		rep.Items = append(rep.Items, inspect(item))
	}

	// The services profile additionally reconciles the two representations of
	// the launchd job database. A root is only a complete service root when the
	// binary cache is present, the root is not a Recovery stub, and the cache and
	// the on-disk XML jobs do not conflict (FatalReasons is empty). Cache-only and
	// dir-only jobs are tolerated, and dangling program references are recorded as
	// warnings rather than completion blockers, since real builds carry jobs in one
	// representation and omit optional programs.
	if spec.Profile == IntelProfileServices {
		db, dbErr := inspectIntelServicesDB(root)
		if dbErr != nil {
			fail("launchd_jobs", intelLaunchdCacheRel, dbErr.Error())
		} else {
			rep.ServicesJobs = db
			for _, reason := range db.FatalReasons() {
				fail("launchd_jobs", intelLaunchdCacheRel, reason)
			}
		}
	}

	// Symlinks met on the way to each item path. Absolute links resolving
	// inside the root are how macOS itself lays out /etc, /var and /tmp.
	for _, item := range rep.Items {
		for _, rel := range item.Candidates {
			_, issues, _ := resolveIntelPath(root, rel)
			rep.Symlinks = append(rep.Symlinks, issues...)
			for _, issue := range issues {
				if issue.Dangerous {
					ready = false
				}
			}
		}
	}

	rep.Missing = normalizeSorted(rep.Missing)
	rep.OptionalMissing = normalizeSorted(rep.OptionalMissing)
	rep.Errors = dedupeInventoryErrors(rep.Errors)
	rep.Unresolved = dedupeUnresolved(rep.Unresolved)
	rep.Symlinks = dedupeSymlinkIssues(rep.Symlinks)
	rep.Ready = ready && len(rep.Missing) == 0
	return rep, nil
}

// InspectIntelProfiles checks several profiles against one root.
func InspectIntelProfiles(root string, profiles []IntelProfile, opts IntelProfileOptions) (*IntelProfileSetReport, error) {
	if len(profiles) == 0 {
		profiles = IntelProfiles()
	}
	set := &IntelProfileSetReport{Root: root, Ready: true, Profiles: []IntelProfileReport{}}
	for _, p := range profiles {
		rep, err := InspectIntelProfile(root, p, opts)
		if err != nil {
			return nil, err
		}
		if !rep.Ready {
			set.Ready = false
		}
		set.Profiles = append(set.Profiles, *rep)
	}
	return set, nil
}

func inspectProfileItem(root string, item IntelProfileItem, cacheImages map[string]bool) IntelItemReport {
	rep := IntelItemReport{
		Name:       item.Name,
		Kind:       item.Kind,
		Required:   !item.Optional,
		Diagnostic: item.Diagnostic,
		Candidates: make([]string, 0, len(item.Paths)),
	}
	for _, p := range item.Paths {
		rep.Candidates = append(rep.Candidates, intelRelPath(p))
	}
	if item.Kind == IntelItemCacheImage {
		for _, p := range item.Paths {
			rel := intelRelPath(p)
			if cacheImages[rel] {
				rep.Present, rep.Valid, rep.Path = true, true, rel
				return rep
			}
		}
		rep.Missing = true
		rep.Reason = "not listed in any dyld shared cache image list"
		return rep
	}

	var abs string
	for _, p := range item.Paths {
		rel := intelRelPath(p)
		resolved, issues, ok := resolveIntelPath(root, rel)
		if !ok {
			// The entry exists as a symlink but escapes the inspected root;
			// it must never be opened.
			if _, lerr := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); lerr == nil {
				rep.Present = true
				rep.Path = rel
				reason := "symlink escapes the inspected root"
				for _, issue := range issues {
					if issue.Dangerous {
						reason = issue.Reason
					}
				}
				rep.Reason = reason
				return rep
			}
			continue
		}
		if _, err := os.Stat(resolved); err != nil {
			continue
		}
		rep.Present = true
		rep.Path = rel
		abs = resolved
		break
	}
	if !rep.Present {
		rep.Missing = true
		rep.Reason = "missing file"
		if item.Kind == IntelItemDirectory {
			rep.Reason = "missing directory"
		}
		return rep
	}

	st, err := os.Stat(abs)
	if err != nil {
		rep.Reason = fmt.Sprintf("stat: %v", err)
		return rep
	}
	switch item.Kind {
	case IntelItemDirectory:
		if !st.IsDir() {
			rep.Reason = "not a directory"
			return rep
		}
		rep.Valid = true
		return rep
	case IntelItemData:
		if !st.Mode().IsRegular() {
			rep.Reason = "not a regular file"
			return rep
		}
		rep.Size = st.Size()
		rep.Valid = true
		return rep
	}

	if !st.Mode().IsRegular() {
		rep.Reason = "not a regular file"
		return rep
	}
	rep.Size = st.Size()
	macho, err := inspectMachOFile(abs, rep.Path)
	rep.MachO = macho
	if err != nil {
		rep.Reason = err.Error()
		return rep
	}
	macho.Valid = true
	for _, sl := range macho.Slices {
		rep.Archs = append(rep.Archs, sl.Architecture)
	}
	want := item.Archs
	if len(want) == 0 {
		want = intelDefaultArchs
	}
	have := false
	for _, sl := range macho.Slices {
		if slices.Contains(want, sl.Architecture) {
			have = true
			break
		}
	}
	if !have {
		rep.Reason = fmt.Sprintf("no %s slice (found: %s)", strings.Join(want, "/"), strings.Join(rep.Archs, ", "))
		return rep
	}
	rep.Valid = true
	return rep
}

// intelCacheImageIndex collects every image path declared by the valid shared
// caches and their declared subcaches.
func intelCacheImageIndex(root string, caches []IntelSharedCache) (map[string]bool, []IntelCacheImageSource, []IntelInventoryError) {
	images := map[string]bool{}
	sources := []IntelCacheImageSource{}
	errs := []IntelInventoryError{}
	seenFile := map[string]bool{}

	add := func(arch, rel string) {
		if seenFile[rel] {
			return
		}
		seenFile[rel] = true
		src := IntelCacheImageSource{Architecture: arch, Path: rel, Valid: false}
		list, err := readCacheImagePaths(root, rel)
		if err != nil {
			src.Error = err.Error()
			errs = append(errs, IntelInventoryError{Item: "dyld_shared_cache_images", Path: rel, Reason: err.Error()})
			sources = append(sources, src)
			return
		}
		src.Valid = true
		src.Images = len(list)
		for _, p := range list {
			images[p] = true
		}
		sources = append(sources, src)
	}

	for _, c := range caches {
		if !c.Valid {
			continue
		}
		add(c.Architecture, intelRelPath(c.Path))
		for _, sc := range c.Subcaches {
			if !sc.Valid || sc.Path == "" {
				continue
			}
			add(c.Architecture, intelRelPath(sc.Path))
		}
	}
	return images, sources, errs
}

const (
	dyldCacheImageInfoSize = 32
	maxCacheImages         = 1 << 20
	maxCacheImagePathLen   = 1024
)

// readCacheImagePaths reads one cache file's image list. Paths are returned
// root-relative (leading slash removed).
func readCacheImagePaths(root, rel string) ([]string, error) {
	abs := filepath.Join(root, filepath.FromSlash(rel))
	f, err := os.Open(abs)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	size := st.Size()
	h, err := readCacheHeader(f, size)
	if err != nil {
		return nil, err
	}
	if h.ImagesCount == 0 {
		return nil, nil
	}
	if h.ImagesCount > maxCacheImages {
		return nil, fmt.Errorf("imagesCount %d exceeds limit %d", h.ImagesCount, maxCacheImages)
	}
	if uint64(h.ImagesOffset) < dyldCacheHeaderSize {
		return nil, fmt.Errorf("imagesOffset 0x%x overlaps dyld_cache_header", h.ImagesOffset)
	}
	tableSize := uint64(h.ImagesCount) * dyldCacheImageInfoSize
	if uint64(h.ImagesOffset) > uint64(size) || tableSize > uint64(size)-uint64(h.ImagesOffset) {
		return nil, fmt.Errorf("image table (offset 0x%x, count %d) extends past EOF (%d)", h.ImagesOffset, h.ImagesCount, size)
	}
	table := make([]byte, tableSize)
	if _, err := f.ReadAt(table, int64(h.ImagesOffset)); err != nil {
		return nil, fmt.Errorf("read image table: %w", err)
	}
	out := make([]string, 0, h.ImagesCount)
	for i := uint32(0); i < h.ImagesCount; i++ {
		entry := table[uint64(i)*dyldCacheImageInfoSize : uint64(i+1)*dyldCacheImageInfoSize]
		pathOff := uint32(entry[24]) | uint32(entry[25])<<8 | uint32(entry[26])<<16 | uint32(entry[27])<<24
		if uint64(pathOff) >= uint64(size) {
			return nil, fmt.Errorf("image %d path offset 0x%x extends past EOF", i, pathOff)
		}
		raw := make([]byte, maxCacheImagePathLen)
		n, readErr := f.ReadAt(raw, int64(pathOff))
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("read image %d path: %w", i, readErr)
		}
		raw = raw[:n]
		if idx := bytesIndexByte(raw, 0); idx >= 0 {
			raw = raw[:idx]
		}
		if len(raw) == 0 {
			return nil, fmt.Errorf("image %d has an empty path", i)
		}
		p := string(raw)
		if p[0] != '/' {
			return nil, fmt.Errorf("image %d path %q is not absolute", i, p)
		}
		if strings.Contains(p, "..") || hasControlByte(p) {
			return nil, fmt.Errorf("image %d path %q is not a clean absolute path", i, p)
		}
		out = append(out, intelRelPath(p))
	}
	return out, nil
}

func bytesIndexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

func hasControlByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// resolveIntelDependency maps one LC_LOAD_DYLIB name onto a root file or cache
// image. It returns a short location description when resolved.
func resolveIntelDependency(root, ownerRel, dep string, rpaths []string, cacheImages map[string]bool) (string, bool) {
	candidates := []string{}
	ownerDir := path.Dir("/" + intelRelPath(ownerRel))

	expand := func(p string) string {
		switch {
		case strings.HasPrefix(p, "@loader_path/"):
			return path.Join(ownerDir, strings.TrimPrefix(p, "@loader_path/"))
		case strings.HasPrefix(p, "@executable_path/"):
			return path.Join(ownerDir, strings.TrimPrefix(p, "@executable_path/"))
		}
		return p
	}

	switch {
	case strings.HasPrefix(dep, "@rpath/"):
		rest := strings.TrimPrefix(dep, "@rpath/")
		for _, rp := range rpaths {
			rp = expand(rp)
			if !strings.HasPrefix(rp, "/") {
				continue
			}
			candidates = append(candidates, path.Join(rp, rest))
		}
		candidates = append(candidates, path.Join(ownerDir, rest))
	case strings.HasPrefix(dep, "@loader_path/"), strings.HasPrefix(dep, "@executable_path/"):
		candidates = append(candidates, expand(dep))
	case strings.HasPrefix(dep, "/"):
		candidates = append(candidates, dep)
	default:
		candidates = append(candidates, path.Join(ownerDir, dep))
	}

	for _, c := range candidates {
		rel := intelRelPath(path.Clean(c))
		if rel == "" || rel == "." {
			continue
		}
		if cacheImages[rel] {
			return "shared cache", true
		}
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if st, err := os.Stat(abs); err == nil && st.Mode().IsRegular() {
			return "root", true
		}
	}
	return "", false
}

// resolveIntelPath resolves rel inside root the way the guest would: absolute
// symlink targets are resolved against root, never against the host. It
// returns the host path (still inside root), every symlink it followed, and
// ok=false when a link climbs above root or loops. Callers must not open the
// original path without going through this function.
func resolveIntelPath(root, rel string) (abs string, issues []IntelSymlinkIssue, ok bool) {
	rel = intelRelPath(rel)
	queue := strings.Split(rel, "/")
	cur := []string{}
	issues = []IntelSymlinkIssue{}
	hops := 0
	lastSymlink := -1
	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(cur) == 0 {
				if lastSymlink >= 0 {
					issues[lastSymlink].Dangerous = true
					issues[lastSymlink].Reason = "symlink escapes the inspected root"
				} else {
					issues = append(issues, IntelSymlinkIssue{
						Path: rel, Dangerous: true, Reason: "path escapes the inspected root",
					})
				}
				return "", issues, false
			}
			cur = cur[:len(cur)-1]
			continue
		}
		candidateRel := strings.Join(append(slices.Clone(cur), seg), "/")
		candidateAbs := filepath.Join(root, filepath.FromSlash(candidateRel))
		st, err := os.Lstat(candidateAbs)
		if err != nil {
			// Missing or unreadable prefix: report a path built only from
			// already-resolved (symlink-free) components so the caller's
			// stat cannot follow a symlink outside the root.
			missingRel := strings.Join(append(slices.Clone(cur), seg), "/")
			return filepath.Join(root, filepath.FromSlash(missingRel)), issues, true
		}
		if st.Mode()&fs.ModeSymlink == 0 {
			cur = append(cur, seg)
			continue
		}
		hops++
		if hops > 32 {
			issues = append(issues, IntelSymlinkIssue{
				Path: candidateRel, Dangerous: true, Reason: "symlink loop (more than 32 links)",
			})
			return "", issues, false
		}
		target, err := os.Readlink(candidateAbs)
		if err != nil {
			issues = append(issues, IntelSymlinkIssue{
				Path: candidateRel, Dangerous: true, Reason: fmt.Sprintf("readlink: %v", err),
			})
			return "", issues, false
		}
		issue := IntelSymlinkIssue{Path: candidateRel, Target: target}
		if path.IsAbs(target) {
			// Guest-absolute links resolve against the inspected root.
			cur = nil
			issue.Reason = "absolute symlink resolved inside the root"
		} else {
			issue.Reason = "relative symlink resolved inside the root"
		}
		issues = append(issues, issue)
		lastSymlink = len(issues) - 1
		queue = append(strings.Split(strings.TrimPrefix(target, "/"), "/"), queue...)
	}
	finalRel := strings.Join(cur, "/")
	for i := range issues {
		issues[i].Resolved = finalRel
	}
	return filepath.Join(root, filepath.FromSlash(finalRel)), issues, true
}

func intelRelPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "/")
	return path.Clean(p)
}

func dedupeInventoryErrors(in []IntelInventoryError) []IntelInventoryError {
	out := make([]IntelInventoryError, 0, len(in))
	seen := map[IntelInventoryError]bool{}
	for _, e := range in {
		if seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return out
}

func dedupeUnresolved(in []IntelUnresolvedDependency) []IntelUnresolvedDependency {
	out := make([]IntelUnresolvedDependency, 0, len(in))
	seen := map[IntelUnresolvedDependency]bool{}
	for _, e := range in {
		if seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return out
}

func dedupeSymlinkIssues(in []IntelSymlinkIssue) []IntelSymlinkIssue {
	out := make([]IntelSymlinkIssue, 0, len(in))
	seen := map[IntelSymlinkIssue]bool{}
	for _, e := range in {
		if seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return out
}

// MarshalIntelProfileJSON renders one report as indented JSON.
func MarshalIntelProfileJSON(rep *IntelProfileReport) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}

// inventoryCmd implements the read-only `fwprep inventory` command. main.go
// dispatches to it; the command never writes under -root.
func inventoryCmd(args []string) error {
	fl := flag.NewFlagSet("inventory", flag.ContinueOnError)
	root := fl.String("root", "", "Intel macOS root to inspect (read-only)")
	profileArg := fl.String("profile", "all", "cli, services, display, audio or all")
	expectBuild := fl.String("expect-build", "", "require this ProductBuildVersion")
	sessionDir := fl.String("session-dir", "", "write reports into this session directory (never the root)")
	var selfBuilt stringSliceFlag
	fl.Var(&selfBuilt, "self-built", "item name supplied by the project (repeatable)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *root == "" {
		return fmt.Errorf("inventory: -root is required")
	}
	profiles := []IntelProfile{}
	if strings.EqualFold(*profileArg, "all") {
		profiles = IntelProfiles()
	} else {
		for _, name := range strings.Split(*profileArg, ",") {
			p, err := ParseIntelProfile(name)
			if err != nil {
				return fmt.Errorf("inventory: %w", err)
			}
			profiles = append(profiles, p)
		}
	}
	opts := IntelProfileOptions{ExpectedBuild: *expectBuild, SelfBuilt: selfBuilt}
	set, err := InspectIntelProfiles(*root, profiles, opts)
	if err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	raw, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	fmt.Println(string(raw))
	if *sessionDir != "" {
		manifest := IntelSessionManifest{SourceRoot: set.Root, Profiles: profiles}
		for i := range set.Profiles {
			manifest.Build = set.Profiles[i].Build
			manifest.Version = set.Profiles[i].Version
			break
		}
		// Fill the Jobs/Devices from the launchd job database and the Intel registry.
		// Best effort: warnings never abort writing the profile reports.
		manifest.Warnings = append(manifest.Warnings, PopulateIntelSessionManifest(set.Root, &manifest)...)
		written, err := WriteIntelSessionConfig(*sessionDir, manifest, set.Profiles)
		if err != nil {
			return fmt.Errorf("inventory: %w", err)
		}
		for _, w := range written {
			fmt.Println("wrote", w)
		}
	}
	return nil
}

// stringSliceFlag collects a repeatable string flag.
type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }

func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}
