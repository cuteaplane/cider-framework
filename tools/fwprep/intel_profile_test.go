// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Session config generation: outputs go to the session dir, never the root.
// ---------------------------------------------------------------------------

func TestWriteIntelSessionConfig(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfiles()...)
	before := snapshotIntelTree(t, root)

	reports := []IntelProfileReport{}
	for _, profile := range IntelProfiles() {
		rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reports = append(reports, *rep)
	}
	manifest := IntelSessionManifestFromProfiles(reports)
	manifest.Jobs = []IntelJobEntry{
		{Label: "com.example.test.client", Path: "Library/LaunchDaemons/com.example.test.client.plist", Kind: "daemon", Profiles: []IntelProfile{IntelProfileServices}, Required: true},
	}
	manifest.Devices = []IntelDeviceEntry{
		{Name: "display0", Node: "Devices/display0.bin", Class: "IOMobileFramebuffer", Properties: map[string]string{"width": "1280"}},
	}
	manifest.Plugins = []IntelPluginEntry{
		{Name: "IDroidAudio", Bundle: "Library/Audio/Plug-Ins/HAL/IDroidAudio.driver", Kind: "hal", Arch: "x86_64"},
	}

	sessionDir := filepath.Join(t.TempDir(), "session-abc")
	written, err := WriteIntelSessionConfig(sessionDir, manifest, reports)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"inventory/session.json",
		"inventory/jobs.json",
		"inventory/devices.json",
		"inventory/plugins.json",
	}
	for _, w := range want {
		if !slices.Contains(written, w) {
			t.Fatalf("writes = %v, want %q", written, w)
		}
		raw, err := os.ReadFile(filepath.Join(sessionDir, filepath.FromSlash(w)))
		if err != nil {
			t.Fatalf("read %s: %v", w, err)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("%s is not valid JSON: %v", w, err)
		}
	}
	for _, profile := range IntelProfiles() {
		rel := "inventory/report-" + string(profile) + ".json"
		if !slices.Contains(written, rel) {
			t.Fatalf("no report written for %s: %v", profile, written)
		}
	}
	// The inspected root must be untouched.
	after := snapshotIntelTree(t, root)
	if len(before) != len(after) {
		t.Fatalf("root gained/lost entries: %d -> %d", len(before), len(after))
	}
	for rel, want := range before {
		if got := after[rel]; got != want {
			t.Fatalf("root entry %q changed: %q -> %q", rel, want, got)
		}
	}
}

func TestWriteIntelSessionConfigRejectsUnsafeEntries(t *testing.T) {
	sessionDir := filepath.Join(t.TempDir(), "session")
	base := IntelSessionManifest{SourceRoot: "/tmp/source-root"}

	cases := []struct {
		name string
		job  IntelJobEntry
	}{
		{"absolute", IntelJobEntry{Label: "a", Path: "/etc/passwd"}},
		{"escape", IntelJobEntry{Label: "b", Path: "../../outside.plist"}},
		{"empty_label", IntelJobEntry{Label: " ", Path: "ok.plist"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			m.Jobs = []IntelJobEntry{tc.job}
			if _, err := WriteIntelSessionConfig(sessionDir, m, nil); err == nil {
				t.Fatalf("unsafe job %+v accepted", tc.job)
			}
		})
	}

	t.Run("duplicate_label", func(t *testing.T) {
		m := base
		m.Jobs = []IntelJobEntry{
			{Label: "dup", Path: "a.plist"},
			{Label: "dup", Path: "b.plist"},
		}
		if _, err := WriteIntelSessionConfig(sessionDir, m, nil); err == nil {
			t.Fatal("duplicate job label accepted")
		}
	})

	t.Run("session_inside_root", func(t *testing.T) {
		root := t.TempDir()
		if _, err := WriteIntelSessionConfig(filepath.Join(root, "session"), IntelSessionManifest{SourceRoot: root}, nil); err == nil {
			t.Fatal("session dir inside source root accepted")
		}
	})

	t.Run("session_is_root", func(t *testing.T) {
		root := t.TempDir()
		if _, err := WriteIntelSessionConfig(root, IntelSessionManifest{SourceRoot: root}, nil); err == nil {
			t.Fatal("session dir equal to source root accepted")
		}
	})
}

func TestWriteIntelSessionConfigRejectsSymlinkTarget(t *testing.T) {
	sessionDir := filepath.Join(t.TempDir(), "session")
	outDir := filepath.Join(sessionDir, "inventory")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(outDir, "jobs.json")); err != nil {
		t.Fatal(err)
	}
	m := IntelSessionManifest{Jobs: []IntelJobEntry{{Label: "a", Path: "a.plist"}}}
	if _, err := WriteIntelSessionConfig(sessionDir, m, nil); err == nil {
		t.Fatal("symlinked output target accepted")
	}
	if raw, err := os.ReadFile(outside); err != nil || string(raw) != "{}" {
		t.Fatalf("outside file was modified: %q err=%v", raw, err)
	}
}

func TestIntelSessionManifestFromProfiles(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI, IntelProfileServices)
	reports := []IntelProfileReport{}
	for _, profile := range []IntelProfile{IntelProfileCLI, IntelProfileServices} {
		rep, err := InspectIntelProfile(root, profile, IntelProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reports = append(reports, *rep)
	}
	m := IntelSessionManifestFromProfiles(reports)
	if m.SchemaVersion != IntelSessionSchemaVersion {
		t.Fatalf("schema version = %d", m.SchemaVersion)
	}
	if !slices.Equal(m.Profiles, []IntelProfile{IntelProfileCLI, IntelProfileServices}) {
		t.Fatalf("profiles = %v", m.Profiles)
	}
	if m.Build != testProductBuild || m.Version != testProductVersion {
		t.Fatalf("build/version = %q/%q", m.Build, m.Version)
	}
	if m.Jobs == nil || m.Devices == nil || m.Plugins == nil {
		t.Fatalf("manifest slices must be non-nil: %+v", m)
	}
}

func TestInventoryCmd(t *testing.T) {
	root := makeProfileTestRoot(t, IntelProfileCLI)
	sessionDir := filepath.Join(t.TempDir(), "session")
	if err := inventoryCmd([]string{"-root", root, "-profile", "cli", "-session-dir", sessionDir, "-expect-build", testProductBuild}); err != nil {
		t.Fatalf("inventoryCmd failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessionDir, "inventory", "report-cli.json")); err != nil {
		t.Fatalf("cli report not written: %v", err)
	}
	parsed := []IntelProfile{}
	raw, err := os.ReadFile(filepath.Join(sessionDir, "inventory", "session.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m IntelSessionManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	parsed = m.Profiles
	if !slices.Equal(parsed, []IntelProfile{IntelProfileCLI}) {
		t.Fatalf("session profiles = %v", parsed)
	}
	if err := inventoryCmd([]string{"-root", root, "-profile", "bogus"}); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

// ---------------------------------------------------------------------------
// Real read-only probe. Set CIDER_INTEL_PROBE_ROOT to a local macOS root.
// ---------------------------------------------------------------------------

func TestIntelProfileReadOnlyProbe(t *testing.T) {
	root := strings.TrimSpace(os.Getenv("CIDER_INTEL_PROBE_ROOT"))
	if root == "" {
		t.Skip("set CIDER_INTEL_PROBE_ROOT to inspect a real read-only macOS root")
	}
	before := snapshotIntelTree(t, root)

	set, err := InspectIntelProfiles(root, IntelProfiles(), IntelProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range set.Profiles {
		rep := &set.Profiles[i]
		t.Logf("profile=%s ready=%v build=%s missing=%v optional_missing=%v unresolved=%d",
			rep.Profile, rep.Ready, rep.Build, rep.Missing, rep.OptionalMissing, len(rep.Unresolved))
	}
	if out := strings.TrimSpace(os.Getenv("CIDER_INTEL_PROBE_OUT")); out != "" {
		raw, err := json.MarshalIndent(set, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	after := snapshotIntelTree(t, root)
	if len(before) != len(after) {
		t.Fatalf("probe changed the root: %d -> %d entries", len(before), len(after))
	}
	for rel, want := range before {
		if got := after[rel]; got != want {
			t.Fatalf("probe modified %q: %q -> %q", rel, want, got)
		}
	}

	cli := findProfileReport(set, IntelProfileCLI)
	if cli == nil || !cli.Ready {
		t.Fatalf("cli profile is not ready on %s: %+v", root, cli)
	}
	services := findProfileReport(set, IntelProfileServices)
	if services == nil || services.Ready {
		t.Fatalf("services profile should report missing launchd/xpcproxy: %+v", services)
	}
	for _, want := range []string{"sbin/launchd", "usr/libexec/xpcproxy"} {
		if !slices.Contains(services.Missing, want) {
			t.Errorf("services missing lacks %q: %v", want, services.Missing)
		}
	}
	display := findProfileReport(set, IntelProfileDisplay)
	if display == nil || display.Ready {
		t.Fatalf("display profile should report missing WindowServer: %+v", display)
	}
	audio := findProfileReport(set, IntelProfileAudio)
	if audio == nil || audio.Ready {
		t.Fatalf("audio profile should report missing coreaudiod: %+v", audio)
	}
	if !slices.Contains(audio.Missing, "usr/sbin/coreaudiod") && !slices.Contains(audio.Missing, "System/Library/CoreServices/coreaudiod") {
		t.Errorf("audio missing lacks coreaudiod: %v", audio.Missing)
	}
}

func findProfileReport(set *IntelProfileSetReport, profile IntelProfile) *IntelProfileReport {
	for i := range set.Profiles {
		if set.Profiles[i].Profile == profile {
			return &set.Profiles[i]
		}
	}
	return nil
}
