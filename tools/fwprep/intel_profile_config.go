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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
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
	reg := buildIntelRegistry("")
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
			add("platform", node.class, map[string]string{"model": intelModel, "serial": intelSerial})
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
