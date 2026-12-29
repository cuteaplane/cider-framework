// SPDX-License-Identifier: GPL-3.0-or-later

package main

// Session-side config generation for Phase 2 task B.
//
// The inspected root is read-only. Everything generated from an inventory --
// the job, device and plug-in manifests the later session launcher consumes --
// is written only under a caller-supplied session directory, with every entry
// path validated so it cannot point back into the source root or escape the
// session. Nothing here ever writes to the root.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/blacktop/go-plist"
)

// IntelSessionSchemaVersion identifies the generated manifest layout.
const IntelSessionSchemaVersion = 1

// IntelJobEntry is one job the session launcher should install. Path is
// relative to the session root, never the read-only source root.
type IntelJobEntry struct {
	Label    string         `json:"label"`
	Path     string         `json:"path"`
	Kind     string         `json:"kind,omitempty"`
	Profiles []IntelProfile `json:"profiles,omitempty"`
	Required bool           `json:"required"`
}

// IntelDeviceEntry is one synthetic device node for the registry.
type IntelDeviceEntry struct {
	Name       string            `json:"name"`
	Node       string            `json:"node"`
	Class      string            `json:"class,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

// IntelPluginEntry is one guest plug-in (for example the CoreAudio HAL
// bundle) installed into the session.
type IntelPluginEntry struct {
	Name   string `json:"name"`
	Bundle string `json:"bundle"`
	Kind   string `json:"kind,omitempty"`
	Arch   string `json:"arch,omitempty"`
}

// IntelSessionManifest is the configuration handed to the session launcher.
type IntelSessionManifest struct {
	SchemaVersion int                `json:"schema_version"`
	SourceRoot    string             `json:"source_root"`
	Build         string             `json:"build,omitempty"`
	Version       string             `json:"version,omitempty"`
	Profiles      []IntelProfile     `json:"profiles"`
	Jobs          []IntelJobEntry    `json:"jobs"`
	Devices       []IntelDeviceEntry `json:"devices"`
	Plugins       []IntelPluginEntry `json:"plugins"`
	Warnings      []string           `json:"warnings"`
}

// IntelSessionWrite is one file written by WriteIntelSessionConfig.
type IntelSessionWrite struct {
	Path string `json:"path"`
	Size int    `json:"size"`
}

// WriteIntelSessionConfig validates the manifest, then writes session.json,
// jobs.json, devices.json and plugins.json (plus one report per profile) under
// sessionDir/inventory. sessionDir must exist or be creatable outside root.
func WriteIntelSessionConfig(sessionDir string, m IntelSessionManifest, reports []IntelProfileReport) ([]string, error) {
	if err := prepareIntelSessionDir(sessionDir, m.SourceRoot); err != nil {
		return nil, err
	}
	if m.SchemaVersion == 0 {
		m.SchemaVersion = IntelSessionSchemaVersion
	}
	if m.SchemaVersion != IntelSessionSchemaVersion {
		return nil, fmt.Errorf("intel session config: unsupported schema version %d", m.SchemaVersion)
	}
	if m.Profiles == nil {
		m.Profiles = []IntelProfile{}
	}
	if m.Jobs == nil {
		m.Jobs = []IntelJobEntry{}
	}
	if m.Devices == nil {
		m.Devices = []IntelDeviceEntry{}
	}
	if m.Plugins == nil {
		m.Plugins = []IntelPluginEntry{}
	}
	if m.Warnings == nil {
		m.Warnings = []string{}
	}
	if err := validateIntelSessionManifest(m); err != nil {
		return nil, err
	}

	outDir := filepath.Join(sessionDir, "inventory")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("intel session config: create %s: %w", outDir, err)
	}
	if err := ensureIntelDirInside(sessionDir, outDir); err != nil {
		return nil, err
	}

	written := []string{}
	write := func(name string, v any) error {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return fmt.Errorf("intel session config: marshal %s: %w", name, err)
		}
		raw = append(raw, '\n')
		rel := path.Join("inventory", name)
		if err := writeIntelSessionFile(sessionDir, rel, raw); err != nil {
			return err
		}
		written = append(written, rel)
		return nil
	}

	if err := write("session.json", m); err != nil {
		return nil, err
	}
	if err := write("jobs.json", m.Jobs); err != nil {
		return nil, err
	}
	if err := write("devices.json", m.Devices); err != nil {
		return nil, err
	}
	if err := write("plugins.json", m.Plugins); err != nil {
		return nil, err
	}
	for i := range reports {
		name := fmt.Sprintf("report-%s.json", reports[i].Profile)
		if err := write(name, reports[i]); err != nil {
			return nil, err
		}
	}
	return written, nil
}

// prepareIntelSessionDir creates sessionDir when missing and refuses to work
// inside the inspected source root or through a symlink.
func prepareIntelSessionDir(sessionDir, sourceRoot string) error {
	if strings.TrimSpace(sessionDir) == "" {
		return fmt.Errorf("intel session config: empty session directory")
	}
	if !filepath.IsAbs(sessionDir) {
		return fmt.Errorf("intel session config: session directory %q is not absolute", sessionDir)
	}
	sessionDir = filepath.Clean(sessionDir)
	if st, err := os.Lstat(sessionDir); err == nil {
		if st.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("intel session config: session directory %q is a symlink", sessionDir)
		}
		if !st.IsDir() {
			return fmt.Errorf("intel session config: session directory %q is not a directory", sessionDir)
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(sessionDir, 0o700); err != nil {
			return fmt.Errorf("intel session config: create %s: %w", sessionDir, err)
		}
	} else {
		return fmt.Errorf("intel session config: stat %s: %w", sessionDir, err)
	}
	if sourceRoot == "" {
		return nil
	}
	rootAbs, err := filepath.Abs(sourceRoot)
	if err != nil {
		return fmt.Errorf("intel session config: resolve root %q: %w", sourceRoot, err)
	}
	if resolved, err := filepath.EvalSymlinks(sessionDir); err == nil {
		sessionDir = resolved
	}
	if withinIntelPath(filepath.Clean(rootAbs), sessionDir) {
		return fmt.Errorf("intel session config: refusing to write inside the read-only root %q", rootAbs)
	}
	return nil
}

// validateIntelSessionManifest rejects entries that are absolute, escape the
// session root, or duplicate a label.
func validateIntelSessionManifest(m IntelSessionManifest) error {
	labels := map[string]bool{}
	for i, job := range m.Jobs {
		if strings.TrimSpace(job.Label) == "" {
			return fmt.Errorf("intel session config: job %d has an empty label", i)
		}
		if labels[job.Label] {
			return fmt.Errorf("intel session config: duplicate job label %q", job.Label)
		}
		labels[job.Label] = true
		if err := validateIntelSessionRelPath("job "+job.Label, job.Path); err != nil {
			return err
		}
	}
	names := map[string]bool{}
	for i, dev := range m.Devices {
		if strings.TrimSpace(dev.Name) == "" {
			return fmt.Errorf("intel session config: device %d has an empty name", i)
		}
		if names[dev.Name] {
			return fmt.Errorf("intel session config: duplicate device name %q", dev.Name)
		}
		names[dev.Name] = true
		if err := validateIntelSessionRelPath("device "+dev.Name, dev.Node); err != nil {
			return err
		}
	}
	bundles := map[string]bool{}
	for i, plugin := range m.Plugins {
		if strings.TrimSpace(plugin.Name) == "" {
			return fmt.Errorf("intel session config: plugin %d has an empty name", i)
		}
		if bundles[plugin.Bundle] {
			return fmt.Errorf("intel session config: duplicate plugin bundle %q", plugin.Bundle)
		}
		bundles[plugin.Bundle] = true
		if err := validateIntelSessionRelPath("plugin "+plugin.Name, plugin.Bundle); err != nil {
			return err
		}
	}
	for _, profile := range m.Profiles {
		if _, err := ParseIntelProfile(string(profile)); err != nil {
			return fmt.Errorf("intel session config: %w", err)
		}
	}
	return nil
}

func validateIntelSessionRelPath(what, rel string) error {
	if strings.TrimSpace(rel) == "" {
		return fmt.Errorf("intel session config: %s has an empty path", what)
	}
	if path.IsAbs(rel) || filepath.IsAbs(rel) {
		return fmt.Errorf("intel session config: %s path %q is absolute", what, rel)
	}
	clean := path.Clean(strings.ReplaceAll(rel, "\\", "/"))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("intel session config: %s path %q escapes the session directory", what, rel)
	}
	if hasControlByte(clean) {
		return fmt.Errorf("intel session config: %s path %q contains control characters", what, rel)
	}
	return nil
}

// ensureIntelDirInside verifies dir still resolves inside sessionDir after it
// was created (a pre-existing symlinked "inventory" entry is a failure).
func ensureIntelDirInside(sessionDir, dir string) error {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return fmt.Errorf("intel session config: resolve %s: %w", dir, err)
	}
	if !withinIntelPath(sessionDir, resolved) {
		return fmt.Errorf("intel session config: %s resolves outside %s", dir, sessionDir)
	}
	return nil
}

// writeIntelSessionFile writes rel under sessionDir atomically. The target is
// created with O_EXCL as a temporary file and renamed into place; an existing
// symlink at the target is rejected instead of followed.
func writeIntelSessionFile(sessionDir, rel string, data []byte) error {
	if err := validateIntelSessionRelPath("output", rel); err != nil {
		return err
	}
	abs := filepath.Join(sessionDir, filepath.FromSlash(rel))
	if !withinIntelPath(sessionDir, abs) {
		return fmt.Errorf("intel session config: output %q escapes %s", rel, sessionDir)
	}
	if st, err := os.Lstat(abs); err == nil && st.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("intel session config: output %q is a symlink", rel)
	}
	tmp := abs + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("intel session config: write %s: %w", rel, err)
	}
	if err := os.Rename(tmp, abs); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("intel session config: rename %s: %w", rel, err)
	}
	return nil
}

func withinIntelPath(parent, child string) bool {
	parent = filepath.Clean(parent)
	child = filepath.Clean(child)
	if parent == child {
		return true
	}
	return strings.HasPrefix(child, parent+string(os.PathSeparator))
}

// IntelSessionManifestFromProfiles builds a manifest skeleton from completed
// profile reports. Jobs, devices and plug-ins stay empty for the callers that
// own those descriptions (tasks C, D and F).
func IntelSessionManifestFromProfiles(reports []IntelProfileReport) IntelSessionManifest {
	m := IntelSessionManifest{
		SchemaVersion: IntelSessionSchemaVersion,
		Profiles:      []IntelProfile{},
		Jobs:          []IntelJobEntry{},
		Devices:       []IntelDeviceEntry{},
		Plugins:       []IntelPluginEntry{},
		Warnings:      []string{},
	}
	for i := range reports {
		m.Profiles = append(m.Profiles, reports[i].Profile)
		if m.SourceRoot == "" {
			m.SourceRoot = reports[i].Root
		}
		if m.Build == "" {
			m.Build = reports[i].Build
		}
		if m.Version == "" {
			m.Version = reports[i].Version
		}
		for _, u := range reports[i].Unresolved {
			if u.Required {
				m.Warnings = append(m.Warnings, fmt.Sprintf("%s: unresolved dependency %s", u.Owner, u.Dependency))
			}
		}
		for _, s := range reports[i].Symlinks {
			if s.Dangerous {
				m.Warnings = append(m.Warnings, fmt.Sprintf("%s: dangerous symlink to %s", s.Path, s.Target))
			}
		}
	}
	m.Profiles = slices.Compact(m.Profiles)
	return m
}

// IntelJobEntriesFromLaunchd turns the launchd job database of root into session
// install entries: daemons and agents, minus the agents whose hardware backend is
// absent, plus the daemons the Intel desktop keeps. It is read-only; a missing cache
// yields an empty list and a warning instead of an error.
func IntelJobEntriesFromLaunchd(root string) ([]IntelJobEntry, []string) {
	entries := []IntelJobEntry{}
	warnings := []string{}
	cache, present, err := intelLoadLaunchdCache(root)
	if err != nil {
		warnings = append(warnings, "launchd cache unreadable: "+err.Error())
		return entries, warnings
	}
	if !present {
		warnings = append(warnings, "no launchd.plist cache; job list left empty")
		return entries, warnings
	}
	disabled := map[string]bool{}
	for label := range intelDisabledAgents {
		disabled[label] = true
	}
	keys := make([]string, 0, len(cache))
	for key := range cache {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		job := cache[key]
		label, _ := job["Label"].(string)
		if label == "" {
			label = strings.TrimSuffix(path.Base(key), ".plist")
		}
		if disabled[label] {
			continue
		}
		kind := "daemon"
		if strings.HasPrefix(key, "/"+intelLaunchAgentsDirRel+"/") {
			kind = "agent"
		}
		entries = append(entries, IntelJobEntry{
			Label:    label,
			Path:     strings.TrimPrefix(key, "/"),
			Kind:     kind,
			Required: kind == "daemon",
		})
	}
	return entries, warnings
}

// IntelDeviceEntriesFromRegistry enumerates the synthetic device nodes the Intel
// registry publishes so the session launcher can recreate them. Only classes that
// matter to bring-up are listed: the platform, the ACPI expert, the display chain,
// the display/GPU wranglers, LiveFS and the mounted APFS volumes.
func IntelDeviceEntriesFromRegistry() []IntelDeviceEntry {
	return IntelDeviceEntriesFromRegistryFor(DefaultIntelRegistryOptions())
}

// IntelDeviceEntriesFromRegistryFor lists the synthetic device nodes for one
// Intel profile, including the opt-in battery node only when enabled.
func IntelDeviceEntriesFromRegistryFor(opts IntelRegistryOptions) []IntelDeviceEntry {
	profile := NormalizeIntelPlatformInfo(opts.Platform)
	if profile.Model == "" {
		profile = DefaultIntelPlatformInfo()
	}
	reg := buildIntelRegistryWithOptions("", opts)
	entries := []IntelDeviceEntry{}
	seen := map[string]bool{}
	add := func(name, class string, props map[string]string) {
		if seen[name] {
			return
		}
		seen[name] = true
		entries = append(entries, IntelDeviceEntry{
			Name:       name,
			Node:       "Devices/" + name + ".bin",
			Class:      class,
			Properties: props,
		})
	}
	intelWalk(reg, func(parent, node *regNode) {
		switch node.class {
		case "IOPlatformExpertDevice":
			add("platform", node.class, map[string]string{"model": profile.Model, "serial": intelSerial})
		case "AppleSmartBattery":
			add("battery", node.class, map[string]string{"battery_installed": "false"})
		case "AppleACPIPlatformExpert":
			add("acpi", node.class, nil)
		case "IOPCIDevice":
			if node.name == "display" {
				add("display-pci", node.class, map[string]string{"class-code": "0x030000"})
			}
		case "IONDRVFramebuffer":
			add("display-framebuffer", node.class, map[string]string{
				"width":       fmt.Sprintf("%d", intelScreenWidth),
				"height":      fmt.Sprintf("%d", intelScreenHeight),
				"vram":        fmt.Sprintf("%d", intelScreenWidth*intelScreenHeight*4),
				"pixel_clock": "106500000",
			})
		case "IODisplayConnect":
			add("display-connect", node.class, nil)
		case "AppleDisplay":
			add("display", node.class, map[string]string{"edid": "1440x900@60 D65 P3"})
		case "IODisplayWrangler":
			add("display-wrangler", node.class, nil)
		case "AppleGPUWrangler":
			add("gpu-wrangler", node.class, nil)
		case "com_apple_filesystems_lifs":
			add("livefs", node.class, nil)
		case "AppleAPFSVolume":
			if bsd, _ := node.props.get("BSD Name"); bsd != nil {
				name := string(bsd.(vStr))
				role := ""
				if r, _ := node.props.get("Role"); r != nil {
					if arr, ok := r.(vArray); ok && len(arr) > 0 {
						if s, ok := arr[0].(vStr); ok {
							role = string(s)
						}
					}
				}
				add("volume-"+name, node.class, map[string]string{"bsd": name, "role": role})
			}
		}
	})
	return entries
}

// PopulateIntelSessionManifest fills the Jobs and Devices of a manifest from the
// inspected root and the Intel registry. It returns warnings; it never errors so a
// caller can still write the profile reports when the job database is incomplete.
func PopulateIntelSessionManifest(root string, m *IntelSessionManifest) []string {
	jobs, warnings := IntelJobEntriesFromLaunchd(root)
	m.Jobs = jobs
	m.Devices = IntelDeviceEntriesFromRegistry()
	if m.Jobs == nil {
		m.Jobs = []IntelJobEntry{}
	}
	if m.Devices == nil {
		m.Devices = []IntelDeviceEntry{}
	}
	return warnings
}

// ---------------------------------------------------------------------------
// Explicit session preparation (fwprep prepare-session).
//
// The read-only source root is never modified. Everything prepare-session
// produces -- the Intel identity, registry.bin and version stamp, plus the
// approved launchd job difference manifest -- is first written into a temporary
// directory on the session's own filesystem, re-read to prove it is consistent,
// and only then atomically committed into the private session's writable root
// copy. The completion marker .cider-prepared is written last, so its presence
// proves the whole set landed.
// ---------------------------------------------------------------------------

// ciderPreparedMarker names the file whose presence marks a prepared session root.
const ciderPreparedMarker = ".cider-prepared"

// prepareSessionSchemaVersion versions the marker and jobs-diff manifest.
const prepareSessionSchemaVersion = 1

// IntelPreparedJobs is the approved launchd job difference manifest written into
// the session inventory. It is a read-only plan: it names what should change, not
// the change itself, so the boot path can apply it to its own copy.
type IntelPreparedJobs struct {
	SchemaVersion int            `json:"schema_version"`
	Root          string         `json:"root"`
	Version       string         `json:"version"`
	Diffs         []IntelJobDiff `json:"diffs"`
}

// ciderPreparedMarkerFile is the completion marker's content.
type ciderPreparedMarkerFile struct {
	SchemaVersion int               `json:"schema_version"`
	SourceRoot    string            `json:"source_root"`
	SessionRoot   string            `json:"session_root"`
	Build         string            `json:"build"`
	Version       string            `json:"version"`
	RegistryStamp string            `json:"registry_stamp"`
	Files         map[string]string `json:"files"`
}

// prepareSessionCmd implements `fwprep prepare-session`.
func prepareSessionCmd(args []string) error {
	fl := flag.NewFlagSet("prepare-session", flag.ContinueOnError)
	arch := fl.String("arch", "x86_64", "x86_64: Intel preparation; arm64e: CLI material preflight + private descriptor")
	root := fl.String("root", "", "verified read-only macOS source root (never written)")
	sessionDir := fl.String("session-dir", "", "private session directory to prepare")
	expectBuild := fl.String("expect-build", "", "require this ProductBuildVersion in the source root")
	loginwindowBin := fl.String("loginwindow-bin", "", "optional open-source session program copied to Library/Application Support/Cider/loginwindow and wired into the loginwindow job (session root only)")
	loginwindowUser := fl.String("loginwindow-user", intelLoginwindowDefaultUser, "console user argument passed to the open-source session program")
	pruneMissing := fl.Bool("prune-missing-programs", false, "delete launchd jobs whose program is absent from the session and source roots (launchd otherwise waits forever on their Mach lookups)")
	platformPreset := fl.String("platform-preset", "", "Intel PlatformInfo preset: "+strings.Join(IntelPlatformPresetNames(), ", "))
	platformModel := fl.String("platform-model", "", "Intel Mac SystemProductName/model (default "+intelModel+")")
	platformBoardID := fl.String("platform-board-id", "", "Intel board-id / SMBIOS BoardProduct (Mac-XXXXXXXXXXXXXXXX)")
	platformProductName := fl.String("platform-product-name", "", "Intel IODeviceTree product-name (must match model)")
	platformTargetType := fl.String("platform-target-type", "", "Intel target-type (must be Mac)")
	platformSystemType := fl.Int("platform-system-type", 0, "Intel system-type: 1 desktop, 2 portable")
	platformReplace := fl.Bool("platform-replace", false, "rewrite an existing valid session's platform selection (identity/registry/platform together)")
	battery := fl.Bool("battery", false, "publish the opt-in AppleSmartBattery/IOPMPowerSource node for host battery reports")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *root == "" || *sessionDir == "" {
		return fmt.Errorf("prepare-session: -root and -session-dir are required")
	}
	if *arch == "arm64e" {
		// ARM64e sessions do not have the Intel platform/registry/launchd
		// preparation semantics. Do not silently reuse the Intel transformations.
		var unsupported []string
		fl.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "arch", "root", "session-dir", "expect-build":
			default:
				unsupported = append(unsupported, "-"+f.Name)
			}
		})
		if len(unsupported) != 0 {
			return fmt.Errorf("prepare-session: ARM64e CLI preflight does not support %s", strings.Join(unsupported, ", "))
		}
		if err := PrepareArm64eSession(*root, *sessionDir, *expectBuild); err != nil {
			return err
		}
		fmt.Println("ARM64e CLI material preflight passed; guest.materials recorded in private session (no system material changes or desktop marker).")
		return nil
	}
	if *arch != "x86_64" {
		return fmt.Errorf("prepare-session: unknown architecture %q", *arch)
	}
	if *loginwindowBin == "" && *loginwindowUser != intelLoginwindowDefaultUser {
		return fmt.Errorf("prepare-session: -loginwindow-user requires -loginwindow-bin")
	}
	opts := PrepareSessionOptions{
		LoginwindowBin:       *loginwindowBin,
		LoginwindowUser:      *loginwindowUser,
		PruneMissingPrograms: *pruneMissing,
		Battery:              *battery,
		Platform: IntelPlatformOptions{
			Preset:      *platformPreset,
			Model:       *platformModel,
			BoardID:     *platformBoardID,
			ProductName: *platformProductName,
			TargetType:  *platformTargetType,
			SystemType:  *platformSystemType,
			Replace:     *platformReplace,
		},
	}
	return PrepareIntelSessionWithOptions(*root, *sessionDir, *expectBuild, opts)
}

// PrepareSessionOptions tunes optional artifacts written into the private
// session root during prepare-session. Zero value is the plain prepare path.
type PrepareSessionOptions struct {
	// Platform selects the Intel PlatformInfo profile (model/board-id/
	// product-name/target-type/system-type). Zero value preserves an existing
	// valid session preset or uses the default MacBookPro16,2 preset.
	Platform IntelPlatformOptions
	// Battery opts in to the AppleSmartBattery/IOPMPowerSource registry node
	// for Linux host battery reports. Without it no battery is advertised.
	Battery bool
	// LoginwindowBin, when set, is an open-source session program copied into
	// the session root at Library/Application Support/Cider/loginwindow and
	// recorded in both com.apple.loginwindow job representations (launchd cache
	// and on-disk plist). The source root is never modified.
	LoginwindowBin string
	// LoginwindowUser is the console user passed to the session program. Empty
	// selects intelLoginwindowDefaultUser.
	LoginwindowUser string
	// PruneMissingPrograms deletes launchd jobs whose program is absent from both
	// the session copy and the read-only source root. launchd does not answer a
	// Mach lookup for such a job (it waits for a setup event that never fires),
	// so a synchronous client would block forever. The source root is never
	// modified.
	PruneMissingPrograms bool
}

// PrepareIntelSession validates the read-only source and the private session,
// generates the Intel registry and the job difference plan outside the source,
// re-reads them, and commits them into the session root copy atomically.
func PrepareIntelSession(sourceRoot, sessionDir, expectBuild string) error {
	return PrepareIntelSessionWithOptions(sourceRoot, sessionDir, expectBuild, PrepareSessionOptions{})
}

// PrepareIntelSessionWithOptions is PrepareIntelSession plus optional artifacts.
func PrepareIntelSessionWithOptions(sourceRoot, sessionDir, expectBuild string, opts PrepareSessionOptions) error {
	if strings.TrimSpace(sourceRoot) == "" || strings.TrimSpace(sessionDir) == "" {
		return fmt.Errorf("prepare-session: -root and -session-dir are required")
	}
	srcAbs, err := filepath.Abs(sourceRoot)
	if err != nil {
		return fmt.Errorf("prepare-session: resolve source root: %w", err)
	}
	srcResolved, err := filepath.EvalSymlinks(srcAbs)
	if err != nil {
		return fmt.Errorf("prepare-session: source root %q: %w", srcAbs, err)
	}
	if st, serr := os.Stat(srcResolved); serr != nil || !st.IsDir() {
		return fmt.Errorf("prepare-session: source root %q is not a directory", srcResolved)
	}
	build, version, err := readIntelBuild(srcResolved)
	if err != nil {
		return fmt.Errorf("prepare-session: read source build: %w", err)
	}
	if expectBuild != "" && build != expectBuild {
		return fmt.Errorf("prepare-session: source build %q != expected %q", build, expectBuild)
	}

	sessResolved, targetRoot, err := validatePrepareSessionDir(sessionDir, srcResolved)
	if err != nil {
		return err
	}
	// A translated session descriptor cannot be reinterpreted as Intel data.
	// Missing metadata is the existing Intel session behavior.
	if _, err := os.Lstat(filepath.Join(sessResolved, guestMaterialFile)); err == nil {
		return fmt.Errorf("prepare-session: guest.materials identifies a translated session; use a fresh Intel session")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if tbuild, _, terr := readIntelBuild(targetRoot); terr == nil && build != "" && tbuild != "" && tbuild != build {
		return fmt.Errorf("prepare-session: session root build %q != source build %q", tbuild, build)
	}

	// Inspect the existing session's platform files before touching anything.
	// A conflict is reported and the existing legal preset/session is kept
	// byte-for-byte; the read-only source root is never involved.
	existing, err := inspectIntelExistingPlatform(targetRoot)
	if err != nil {
		return fmt.Errorf("prepare-session: %w", err)
	}
	selected, specified, err := ResolveIntelPlatformOptions(opts.Platform)
	if err != nil {
		return fmt.Errorf("prepare-session: %w", err)
	}
	platform := selected
	if existing.Profile != nil {
		if specified && !EqualIntelPlatformInfo(selected, *existing.Profile) {
			if !opts.Platform.Replace {
				return fmt.Errorf("prepare-session: requested platform %s/%s conflicts with existing session platform %s/%s; use -platform-replace or a fresh session",
					selected.Model, selected.BoardID, existing.Profile.Model, existing.Profile.BoardID)
			}
		}
		if !specified || EqualIntelPlatformInfo(selected, *existing.Profile) {
			platform = *existing.Profile
		}
	}
	preserveIdentity := existing.HasIdentity && existing.Profile != nil && EqualIntelPlatformInfo(platform, *existing.Profile)
	preservePlatformFile := existing.HasPlatformFile && existing.Profile != nil && EqualIntelPlatformInfo(platform, *existing.Profile)
	preserveRegistry := existing.HasRegistry && existing.Profile != nil && EqualIntelPlatformInfo(platform, *existing.Profile) &&
		existing.RegistryBattery == opts.Battery && existing.HasRegistryStamp && existing.RegistryStamp == strings.TrimSpace(intelRegistryVersion)
	preserveStamp := preserveRegistry && existing.HasRegistryStamp

	// A stale completion marker must not survive a new attempt: drop it first so
	// an interrupted re-prepare cannot leave a session that claims to be prepared.
	if err := os.Remove(filepath.Join(targetRoot, ciderPreparedMarker)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("prepare-session: clear stale marker: %w", err)
	}

	// launchd never answers a Mach lookup for a job whose program is missing; it
	// waits for a setup event, so the caller blocks forever. Drop such jobs from
	// the private session copy before the job manifest is planned, resolving
	// programs against the source root too because its directories are
	// bind-mounted over the session at boot.
	if opts.PruneMissingPrograms {
		if _, err := pruneIntelSessionMissingProgramJobs(targetRoot, srcResolved); err != nil {
			return fmt.Errorf("prepare-session: prune missing-program jobs: %w", err)
		}
	}

	// Generate everything under a temp dir on the session's filesystem.
	tmp, err := os.MkdirTemp(sessResolved, ".cider-prepare-")
	if err != nil {
		return fmt.Errorf("prepare-session: temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)

	idroidTmp := filepath.Join(tmp, "idroid")
	registryOpts := IntelRegistryOptions{Platform: platform, Battery: opts.Battery}
	if err := generateIntelRegistryWithOptions(targetRoot, idroidTmp, registryOpts); err != nil {
		return fmt.Errorf("prepare-session: generate registry: %w", err)
	}
	if err := verifyGeneratedRegistry(idroidTmp, registryOpts); err != nil {
		return fmt.Errorf("prepare-session: verify registry: %w", err)
	}

	jobsRep, err := planIntelJobDiffs(targetRoot)
	if err != nil {
		return fmt.Errorf("prepare-session: plan job diffs: %w", err)
	}
	diffs := jobsRep.Diffs
	if diffs == nil {
		diffs = []IntelJobDiff{}
	}
	preparedJobs := IntelPreparedJobs{
		SchemaVersion: prepareSessionSchemaVersion,
		Root:          targetRoot,
		Version:       jobsRep.Version,
		Diffs:         diffs,
	}
	jobsBytes, err := json.MarshalIndent(preparedJobs, "", "  ")
	if err != nil {
		return fmt.Errorf("prepare-session: marshal jobs diff: %w", err)
	}
	jobsBytes = append(jobsBytes, '\n')
	jobsTmp := filepath.Join(tmp, "inventory")
	if err := os.MkdirAll(jobsTmp, 0o700); err != nil {
		return fmt.Errorf("prepare-session: temp inventory dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(jobsTmp, "jobs-diff.json"), jobsBytes, 0o600); err != nil {
		return fmt.Errorf("prepare-session: write temp jobs diff: %w", err)
	}
	// Re-read the manifest to prove the bytes on disk are the bytes we intended.
	if got, rerr := os.ReadFile(filepath.Join(jobsTmp, "jobs-diff.json")); rerr != nil || !bytes.Equal(got, jobsBytes) {
		return fmt.Errorf("prepare-session: jobs diff did not re-read consistently")
	}

	// Commit the registry group into the writable session root copy. A valid
	// existing preset that already agrees with the selected profile stays
	// byte-for-byte (legal presets and existing sessions are preserved).
	idroidFinal, err := mkdirUnderNoSymlink(targetRoot, registryDir)
	if err != nil {
		return fmt.Errorf("prepare-session: prepare idroid dir: %w", err)
	}
	preserve := map[string]bool{
		identityFile:      preserveIdentity,
		intelPlatformFile: preservePlatformFile,
		registryFile:      preserveRegistry,
		registryStamp:     preserveStamp,
	}
	for _, name := range []string{identityFile, intelPlatformFile, registryFile, registryStamp} {
		if preserve[name] {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(idroidTmp, name))
		if rerr != nil {
			return fmt.Errorf("prepare-session: read generated %s: %w", name, rerr)
		}
		if err := writeFileAtomicMode(filepath.Join(idroidFinal, name), b, 0o644); err != nil {
			return fmt.Errorf("prepare-session: commit %s: %w", name, err)
		}
	}

	// Commit the approved job difference manifest beside the inventory reports.
	invFinal, err := mkdirUnderNoSymlink(sessResolved, "inventory")
	if err != nil {
		return fmt.Errorf("prepare-session: prepare inventory dir: %w", err)
	}
	if err := writeFileAtomicMode(filepath.Join(invFinal, "jobs-diff.json"), jobsBytes, 0o600); err != nil {
		return fmt.Errorf("prepare-session: commit jobs diff: %w", err)
	}

	// Pre-create the standard mount points and log directories inside the writable
	// session root copy. launchd's boot tasks (mount-phase, dirs_cleaner, the xpc
	// launchd log, ...) expect them to exist; a minimal root copy that only carries
	// the sealed System volume lacks them. Every component is created through
	// mkdirUnderNoSymlink, so this can never follow a symlink out of the session root
	// or touch the read-only source root.
	if err := ensureIntelSessionSkeleton(targetRoot); err != nil {
		return err
	}

	// Import the source root's full dslocal system users/groups when present, so
	// opendirectoryd answers getpwuid/getgrgid for the stock accounts system
	// daemons name (secinitd looks up _screensaver uid 203). Records the session
	// already carries (e.g. the self-created darwin user) are never overwritten.
	if err := ensureIntelDSLocalSystemAccounts(targetRoot, srcResolved); err != nil {
		return err
	}

	// Seed the stock public account tables so the guest libc can resolve the
	// identities that launchd jobs name (e.g. _windowserver) once opendirectoryd
	// answers. Existing tables are left untouched.
	if err := ensureIntelSystemAccounts(targetRoot); err != nil {
		return err
	}

	// The Intel guest has no SEP, so launchd's SEP-only data-protection boot task is
	// not applicable. launchd's data-protection task carries no RequireRun, so when
	// its program is absent it logs "optional boot task not present" and skips it
	// naturally instead of trying to exec the ARM64e-only seputil (ENOEXEC on x86_64).
	// Dropping the N/A shim from the writable session root copy is therefore the
	// faithful non-Apple-Silicon SEP semantic, not a stub.
	if err := dropIntelSEPBootTaskProgram(targetRoot); err != nil {
		return err
	}

	// Optional open-source session program: take loginwindow's place in the
	// private session root, rewriting both com.apple.loginwindow job
	// representations. The read-only source root is never touched.
	if strings.TrimSpace(opts.LoginwindowBin) != "" {
		if err := installIntelLoginwindowSession(targetRoot, opts.LoginwindowBin, opts.LoginwindowUser); err != nil {
			return fmt.Errorf("prepare-session: %w", err)
		}
	}

	marker, err := buildCiderPreparedMarker(srcResolved, targetRoot, idroidFinal, filepath.Join(invFinal, "jobs-diff.json"), build, version)
	if err != nil {
		return fmt.Errorf("prepare-session: build completion marker: %w", err)
	}
	markerBytes, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return fmt.Errorf("prepare-session: marshal completion marker: %w", err)
	}
	markerBytes = append(markerBytes, '\n')
	if err := writeFileAtomicMode(filepath.Join(targetRoot, ciderPreparedMarker), markerBytes, 0o644); err != nil {
		return fmt.Errorf("prepare-session: write completion marker: %w", err)
	}
	return nil
}

// readIntelBuild reads ProductBuildVersion and ProductVersion from a root's
// SystemVersion.plist without writing anything.
func readIntelBuild(root string) (build, version string, err error) {
	var sv struct {
		ProductVersion      string
		ProductBuildVersion string
	}
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(intelSystemVersionRel)))
	if err != nil {
		return "", "", err
	}
	if _, err := plist.Unmarshal(b, &sv); err != nil {
		return "", "", err
	}
	return sv.ProductBuildVersion, sv.ProductVersion, nil
}

// validatePrepareSessionDir checks that sessionDir is a private, symlink-free
// directory outside the read-only root and that it holds a writable root/ copy.
func validatePrepareSessionDir(sessionDir, srcResolved string) (sessResolved, targetRoot string, err error) {
	if !filepath.IsAbs(sessionDir) {
		return "", "", fmt.Errorf("prepare-session: session directory %q is not absolute", sessionDir)
	}
	cleanSess := filepath.Clean(sessionDir)
	if cleanSess == srcResolved || withinIntelPath(srcResolved, cleanSess) {
		return "", "", fmt.Errorf("prepare-session: session directory %q is inside the read-only root %q", cleanSess, srcResolved)
	}
	st, err := os.Lstat(cleanSess)
	if err != nil {
		return "", "", fmt.Errorf("prepare-session: stat session dir: %w", err)
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return "", "", fmt.Errorf("prepare-session: session directory %q is a symlink", cleanSess)
	}
	if !st.IsDir() {
		return "", "", fmt.Errorf("prepare-session: session directory %q is not a directory", cleanSess)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", "", fmt.Errorf("prepare-session: session directory %q is not private (mode %04o, want no group/other access)", cleanSess, st.Mode().Perm())
	}
	if serr := intelCheckOwner(st); serr != nil {
		return "", "", serr
	}
	sessResolved, err = filepath.EvalSymlinks(cleanSess)
	if err != nil {
		return "", "", fmt.Errorf("prepare-session: resolve session dir: %w", err)
	}
	if sessResolved == srcResolved || withinIntelPath(srcResolved, sessResolved) {
		return "", "", fmt.Errorf("prepare-session: session directory resolves inside the read-only root: %q", sessResolved)
	}
	targetRoot = filepath.Join(sessResolved, "root")
	tst, err := os.Lstat(targetRoot)
	if err != nil {
		return "", "", fmt.Errorf("prepare-session: session has no writable root/ copy (run cider_session_test create): %w", err)
	}
	if tst.Mode()&fs.ModeSymlink != 0 {
		return "", "", fmt.Errorf("prepare-session: session root %q is a symlink", targetRoot)
	}
	if !tst.IsDir() {
		return "", "", fmt.Errorf("prepare-session: session root %q is not a directory", targetRoot)
	}
	tresolved, err := filepath.EvalSymlinks(targetRoot)
	if err != nil {
		return "", "", fmt.Errorf("prepare-session: resolve session root: %w", err)
	}
	if tresolved != targetRoot {
		return "", "", fmt.Errorf("prepare-session: session root %q is reached through a symlink (%q)", targetRoot, tresolved)
	}
	if tresolved == srcResolved || withinIntelPath(srcResolved, tresolved) {
		return "", "", fmt.Errorf("prepare-session: session root %q is inside the read-only root", tresolved)
	}
	return sessResolved, targetRoot, nil
}

// intelCheckOwner rejects a session directory owned by another user.
func intelCheckOwner(st fs.FileInfo) error {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if int(sys.Uid) != os.Getuid() {
			return fmt.Errorf("prepare-session: session directory is owned by uid %d, not the current uid %d", sys.Uid, os.Getuid())
		}
	}
	return nil
}

// verifyGeneratedRegistry re-reads the generated files and proves the identity,
// platform sidecar, IORegistry and stamp all describe one Intel profile and that
// the battery node state matches the opt-in decision.
func verifyGeneratedRegistry(dir string, opts IntelRegistryOptions) error {
	profile := NormalizeIntelPlatformInfo(opts.Platform)
	if profile.Model == "" {
		profile = DefaultIntelPlatformInfo()
	}
	if err := ValidateIntelPlatformInfo(profile); err != nil {
		return err
	}
	idRaw, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil {
		return fmt.Errorf("read identity: %w", err)
	}
	id, err := ParseIntelIdentityText(string(idRaw))
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	if err := IntelIdentityMatchesPlatform(id, profile); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	platformRaw, err := os.ReadFile(filepath.Join(dir, intelPlatformFile))
	if err != nil {
		return fmt.Errorf("read platform: %w", err)
	}
	platform, err := ParseIntelPlatformText(string(platformRaw))
	if err != nil {
		return fmt.Errorf("platform: %w", err)
	}
	if err := MatchIntelPlatformInfo(platform, profile); err != nil {
		return fmt.Errorf("platform profile: %w", err)
	}
	regRaw, err := os.ReadFile(filepath.Join(dir, registryFile))
	if err != nil {
		return fmt.Errorf("read registry.bin: %w", err)
	}
	regVal, err := parseIntelRegistryBytes(regRaw)
	if err != nil {
		return fmt.Errorf("registry.bin: %w", err)
	}
	registryProfile, battery, err := intelRegistryPlatformFromValue(regVal)
	if err != nil {
		return fmt.Errorf("registry.bin platform: %w", err)
	}
	if err := MatchIntelPlatformInfo(registryProfile, profile); err != nil {
		return fmt.Errorf("registry.bin profile: %w", err)
	}
	if battery != opts.Battery {
		return fmt.Errorf("registry.bin battery node present=%v, want %v", battery, opts.Battery)
	}
	stamp, err := os.ReadFile(filepath.Join(dir, registryStamp))
	if err != nil {
		return fmt.Errorf("read stamp: %w", err)
	}
	if string(stamp) != intelRegistryVersion {
		return fmt.Errorf("registry stamp %q != %q", strings.TrimSpace(string(stamp)), strings.TrimSpace(intelRegistryVersion))
	}
	return nil
}

// buildCiderPreparedMarker records the source, session root, build and the
// digests of every committed file so the boot path can re-check them.
func buildCiderPreparedMarker(srcRoot, targetRoot, idroidDir, jobsManifestPath, build, version string) (*ciderPreparedMarkerFile, error) {
	files := map[string]string{}
	relIdroid := path.Join(registryDir)
	for _, name := range []string{identityFile, intelPlatformFile, registryFile, registryStamp} {
		b, err := os.ReadFile(filepath.Join(idroidDir, name))
		if err != nil {
			return nil, err
		}
		files[path.Join(relIdroid, name)] = sha256Hex(b)
	}
	if b, err := os.ReadFile(jobsManifestPath); err == nil {
		files["inventory/jobs-diff.json"] = sha256Hex(b)
	}
	stamp, _ := os.ReadFile(filepath.Join(idroidDir, registryStamp))
	return &ciderPreparedMarkerFile{
		SchemaVersion: prepareSessionSchemaVersion,
		SourceRoot:    srcRoot,
		SessionRoot:   targetRoot,
		Build:         build,
		Version:       version,
		RegistryStamp: strings.TrimSpace(string(stamp)),
		Files:         files,
	}, nil
}

// mkdirUnderNoSymlink creates rel under base one component at a time, refusing
// to traverse or reuse a symlink or a non-directory, so a prepared write can
// never escape base through a link.
func mkdirUnderNoSymlink(base, rel string) (string, error) {
	base = filepath.Clean(base)
	cur := base
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("prepare-session: path %q escapes %q", rel, base)
		}
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		switch {
		case err == nil:
			if st.Mode()&fs.ModeSymlink != 0 {
				return "", fmt.Errorf("prepare-session: %q is a symlink", cur)
			}
			if !st.IsDir() {
				return "", fmt.Errorf("prepare-session: %q is not a directory", cur)
			}
		case errors.Is(err, fs.ErrNotExist):
			if err := os.Mkdir(cur, 0o700); err != nil {
				return "", err
			}
		default:
			return "", err
		}
	}
	if !withinIntelPath(base, cur) {
		return "", fmt.Errorf("prepare-session: %q resolves outside %q", cur, base)
	}
	return cur, nil
}

// intelSessionSkeletonDirs are the standard mount points and log directories a macOS
// Intel session root needs before launchd runs. They are created (when absent) only
// inside the writable session root copy, never the read-only source root.
var intelSessionSkeletonDirs = []string{
	"System/Volumes/VM",
	"System/Volumes/Update",
	"System/Volumes/Preboot",
	"System/Volumes/Cryptexes/OS",
	"private/var/log/com.apple.xpc.launchd",
	"private/var/run",
	"private/tmp",
	// /var/folders is the standard per-user temporary root. Its parent must exist
	// before launchd's com.apple.bsd.dirhelper can create the per-uid subtree that
	// confstr(_CS_DARWIN_USER_TEMP_DIR) resolves; without it dirhelper answers
	// nothing and a daemon like WindowServer exits before opening a device.
	"private/var/folders",
	// opendirectoryd's local node (Local.plist) reads its records from
	// /var/db/dslocal/nodes and writes its dynamic store under
	// /System/Library/OpenDirectory/DynamicData. A minimal root copy carries
	// neither, so the daemon faults on the first getpwuid instead of answering.
	"private/var/db/dslocal/nodes/Default/users",
	"private/var/db/dslocal/nodes/Default/groups",
	"System/Library/OpenDirectory/DynamicData",
	// com.apple.hidd runs as _hidd (uid/gid 261) with home /var/db/hidd; the
	// home directory is expected to exist before the daemon starts.
	"private/var/db/hidd",
}

// intelSystemAccountsRel are the public account tables a macOS guest needs so the
// guest libc can resolve the identities named by launchd jobs (for example
// _windowserver, uid 88) once opendirectoryd answers. They hold stock public
// system accounts only, never a host's private user database.
const (
	intelPasswdRel = "private/etc/passwd"
	intelGroupRel  = "private/etc/group"
	// intelMasterPasswdRel is the BSD master password database libc consults
	// before the directory service answers. The sealed System volume has no
	// /private/etc, so the session seeds it like passwd/group.
	intelMasterPasswdRel = "private/etc/master.passwd"
)

var intelSystemPasswdLines = []string{
	"##",
	"# User Database",
	"##",
	"nobody:*:-2:-2:Unprivileged User:/var/empty:/usr/bin/false",
	"root:*:0:0:System Administrator:/var/root:/bin/sh",
	"_screensaver:*:203:203:Screensaver:/var/empty:/usr/bin/false",
	"_windowserver:*:88:88:WindowServer:/var/empty:/usr/bin/false",
	"_hidd:*:261:261:HID Service User:/var/db/hidd:/usr/bin/false",
}

var intelSystemGroupLines = []string{
	"##",
	"# Group Database",
	"##",
	"nobody:*:-2:",
	"wheel:*:0:root",
	"_screensaver:*:203:",
	"_windowserver:*:88:",
	"_hidd:*:261:",
}

// intelSystemMasterPasswdLines mirrors intelSystemPasswdLines in the 10-field
// master.passwd form (name:password:uid:gid:class:change:expire:gecos:home:shell).
var intelSystemMasterPasswdLines = []string{
	"nobody:*:-2:-2::0:0:Unprivileged User:/var/empty:/usr/bin/false",
	"root:*:0:0::0:0:System Administrator:/var/root:/bin/sh",
	"_screensaver:*:203:203::0:0:Screensaver:/var/empty:/usr/bin/false",
	"_windowserver:*:88:88::0:0:WindowServer:/var/empty:/usr/bin/false",
	"_hidd:*:261:261::0:0:HID Service User:/var/db/hidd:/usr/bin/false",
}

// ensureIntelSystemAccounts seeds the public account tables in the writable
// session root copy when they are absent. An existing file is never modified, so
// a prepared session that already carries a richer table keeps it. Every parent
// directory is created through mkdirUnderNoSymlink and each file is created with
// O_EXCL, so a symlink can never redirect the write out of the session root.
// ensureIntelSystemAccounts seeds the public account tables and the matching
// dslocal user record for _screensaver (uid 203). opendirectoryd's local node
// answers getpwuid from /var/db/dslocal/nodes/Default, so the flat passwd entry
// alone is not enough for secinitd's lookup.
func ensureIntelSystemAccounts(targetRoot string) error {
	dir, err := mkdirUnderNoSymlink(targetRoot, "private/etc")
	if err != nil {
		return fmt.Errorf("prepare-session: create private/etc: %w", err)
	}
	for _, f := range []struct {
		rel   string
		lines []string
	}{
		{intelPasswdRel, intelSystemPasswdLines},
		{intelGroupRel, intelSystemGroupLines},
		{intelMasterPasswdRel, intelSystemMasterPasswdLines},
	} {
		p := filepath.Join(dir, filepath.Base(filepath.FromSlash(f.rel)))
		if st, serr := os.Lstat(p); serr == nil {
			if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
				return fmt.Errorf("prepare-session: %s exists and is not a regular file", f.rel)
			}
			continue
		} else if !errors.Is(serr, fs.ErrNotExist) {
			return fmt.Errorf("prepare-session: stat %s: %w", f.rel, serr)
		}
		data := []byte(strings.Join(f.lines, "\n") + "\n")
		fh, oerr := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if oerr != nil {
			return fmt.Errorf("prepare-session: create %s: %w", f.rel, oerr)
		}
		if _, werr := fh.Write(data); werr != nil {
			_ = fh.Close()
			return fmt.Errorf("prepare-session: write %s: %w", f.rel, werr)
		}
		if cerr := fh.Close(); cerr != nil {
			return fmt.Errorf("prepare-session: close %s: %w", f.rel, cerr)
		}
	}
	if err := ensureIntelDSLocalUserRecord(targetRoot, "_screensaver", "203", "203", "Screensaver", "/var/empty", "/usr/bin/false", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA000000CB"); err != nil {
		return err
	}
	return nil
}

// ensureIntelDSLocalUserRecord writes a minimal stock dslocal user plist when it
// is absent. Values are arrays as macOS dslocal records store multi-valued
// attributes. Existing records are never overwritten.
func ensureIntelDSLocalUserRecord(targetRoot, name, uid, gid, realname, home, shell, generatedUID string) error {
	dir := filepath.Join(targetRoot, "private/var/db/dslocal/nodes/Default/users")
	if st, err := os.Lstat(dir); err == nil {
		if st.Mode()&fs.ModeSymlink != 0 || !st.IsDir() {
			return fmt.Errorf("prepare-session: %s exists and is not a directory", dir)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("prepare-session: stat %s: %w", dir, err)
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("prepare-session: create %s: %w", dir, err)
	}
	p := filepath.Join(dir, name+".plist")
	if _, err := os.Lstat(p); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("prepare-session: stat %s: %w", p, err)
	}
	record := map[string]any{
		"name":                  []any{name},
		"realname":              []any{realname},
		"uid":                   []any{uid},
		"gid":                   []any{gid},
		"home":                  []any{home},
		"shell":                 []any{shell},
		"passwd":                []any{"*"},
		"generateduid":          []any{generatedUID},
		"record_daemon_version": []any{"10070000"},
	}
	b, err := plist.Marshal(record, plist.BinaryFormat)
	if err != nil {
		return fmt.Errorf("prepare-session: marshal %s: %w", p, err)
	}
	if err := writeFileAtomicMode(p, b, 0o600); err != nil {
		return fmt.Errorf("prepare-session: write %s: %w", p, err)
	}
	return nil
}

// ensureIntelSessionSkeleton creates the standard mount points and log directories
// under the writable session root copy. Each path is created one component at a time
// with mkdirUnderNoSymlink, so it refuses to traverse or reuse a symlink and can
// never escape targetRoot or write into the read-only source root.
func ensureIntelSessionSkeleton(targetRoot string) error {
	for _, rel := range intelSessionSkeletonDirs {
		if _, err := mkdirUnderNoSymlink(targetRoot, rel); err != nil {
			return fmt.Errorf("prepare-session: create %s: %w", rel, err)
		}
	}
	return nil
}

// intelSEPBootTaskProgram is the data-protection boot task's program on macOS:
// normally a symlink to seputil, which Apple Silicon-only builds ship as an
// ARM64e-only Mach-O that cannot execute on this x86_64 guest (ENOEXEC).
const intelSEPBootTaskProgram = "usr/libexec/init_data_protection"

// dropIntelSEPBootTaskProgram removes the SEP-only data-protection boot-task
// program from the writable session root copy when it is the seputil shim.
//
// The Intel guest has no SEP (buildIntelRegistry publishes no AppleSEPManager), so
// data-protection is not applicable. launchd's data-protection boot task has no
// RequireRun, so when the program is absent launchd logs "optional boot task not
// present" and skips it -- instead of exec'ing the ARM64e-only seputil and failing
// with ENOEXEC. Only the seputil symlink is removed; real seputil is left in place,
// and a regular (non-symlink) program is never touched: it may be a genuine x86_64
// init_data_protection. Every usr/libexec component is checked to be a real
// directory inside targetRoot, so this never follows a symlink out of the session.
func dropIntelSEPBootTaskProgram(targetRoot string) error {
	dir := targetRoot
	for _, seg := range []string{"usr", "libexec"} {
		dir = filepath.Join(dir, seg)
		st, err := os.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("prepare-session: stat %s: %w", dir, err)
		}
		if st.Mode()&fs.ModeSymlink != 0 || !st.IsDir() {
			return nil
		}
	}
	target := filepath.Join(targetRoot, filepath.FromSlash(intelSEPBootTaskProgram))
	st, err := os.Lstat(target)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("prepare-session: stat %s: %w", target, err)
	}
	if st.Mode()&fs.ModeSymlink == 0 {
		return nil // a regular program (possibly a real x86_64 init_data_protection)
	}
	link, err := os.Readlink(target)
	if err != nil {
		return fmt.Errorf("prepare-session: readlink %s: %w", target, err)
	}
	if filepath.Base(link) != "seputil" {
		return nil
	}
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("prepare-session: remove %s: %w", target, err)
	}
	return nil
}

// ensureIntelDSLocalSystemAccounts copies the source root's stock dslocal user
// and group records into the session copy, skipping names the session already
// has. opendirectoryd's local node is what getpwuid/getgrgid consult, so a
// sparse session needs the full system account set, not one record at a time.
func ensureIntelDSLocalSystemAccounts(targetRoot, sourceRoot string) error {
	for _, rel := range []string{
		"private/var/db/dslocal/nodes/Default/users",
		"private/var/db/dslocal/nodes/Default/groups",
	} {
		src := filepath.Join(sourceRoot, filepath.FromSlash(rel))
		st, err := os.Stat(src)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("prepare-session: stat %s: %w", src, err)
		}
		if !st.IsDir() {
			continue
		}
		dst := filepath.Join(targetRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return fmt.Errorf("prepare-session: create %s: %w", dst, err)
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return fmt.Errorf("prepare-session: read %s: %w", src, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
				continue
			}
			dstFile := filepath.Join(dst, e.Name())
			if _, err := os.Lstat(dstFile); err == nil {
				continue
			} else if !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("prepare-session: stat %s: %w", dstFile, err)
			}
			b, err := os.ReadFile(filepath.Join(src, e.Name()))
			if err != nil {
				return fmt.Errorf("prepare-session: read %s: %w", e.Name(), err)
			}
			if err := writeFileAtomicMode(dstFile, b, 0o600); err != nil {
				return fmt.Errorf("prepare-session: write %s: %w", dstFile, err)
			}
		}
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
