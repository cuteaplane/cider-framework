// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makePrepareSource builds a minimal read-only Intel source root: a build-number
// SystemVersion plus a kernel the registry version is read from.
func makePrepareSource(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeTestSystemVersion(t, root, nil)
	kern := filepath.Join(root, "System/Library/Kernels/kernel")
	if err := os.MkdirAll(filepath.Dir(kern), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kern, []byte("junk Darwin Kernel Version 25.6.0: Sat Nov 1 2025/RELEASE_X86_64 more\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// makePrepareSession builds a private (0700) session directory with a writable
// root/ copy that already carries SystemVersion, the kernel and a launchd cache.
func makePrepareSession(t *testing.T) string {
	t.Helper()
	sess := filepath.Join(t.TempDir(), "session")
	if err := os.Mkdir(sess, 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(sess, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestSystemVersion(t, root, nil)
	kern := filepath.Join(root, "System/Library/Kernels/kernel")
	if err := os.MkdirAll(filepath.Dir(kern), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kern, []byte("junk Darwin Kernel Version 25.6.0: Sat Nov 1 2025/RELEASE_X86_64 more\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeJobPlist(t, root, intelLaunchdCacheRel, map[string]any{"LaunchDaemons": map[string]any{}}, true)
	return sess
}

func snapshotSame(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("tree gained/lost entries: %d -> %d", len(before), len(after))
	}
	for rel, want := range before {
		if got := after[rel]; got != want {
			t.Fatalf("entry %q changed: %q -> %q", rel, want, got)
		}
	}
}

func TestPrepareIntelSessionSuccess(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	before := snapshotIntelTree(t, src)

	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", testProductBuild}); err != nil {
		t.Fatalf("prepare-session failed: %v", err)
	}

	sessRoot := filepath.Join(sess, "root")
	idroid := filepath.Join(sessRoot, filepath.FromSlash(registryDir))
	for _, name := range []string{identityFile, registryFile, registryStamp} {
		if _, err := os.Stat(filepath.Join(idroid, name)); err != nil {
			t.Fatalf("missing prepared %s: %v", name, err)
		}
	}
	if _, err := readRegistry(filepath.Join(idroid, registryFile)); err != nil {
		t.Fatalf("prepared registry.bin does not parse: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(sessRoot, ciderPreparedMarker))
	if err != nil {
		t.Fatalf("completion marker missing: %v", err)
	}
	var marker ciderPreparedMarkerFile
	if err := json.Unmarshal(raw, &marker); err != nil {
		t.Fatalf("marker is not JSON: %v", err)
	}
	if marker.Build != testProductBuild {
		t.Errorf("marker build = %q", marker.Build)
	}
	if marker.RegistryStamp != strings.TrimSpace(macRegistryVersion) {
		t.Errorf("marker stamp = %q", marker.RegistryStamp)
	}
	if len(marker.Files) != 4 {
		t.Errorf("marker should digest identity, registry, stamp and jobs-diff: %v", marker.Files)
	}

	jraw, err := os.ReadFile(filepath.Join(sess, "inventory", "jobs-diff.json"))
	if err != nil {
		t.Fatalf("jobs-diff manifest missing: %v", err)
	}
	var pj IntelPreparedJobs
	if err := json.Unmarshal(jraw, &pj); err != nil {
		t.Fatalf("jobs-diff is not JSON: %v", err)
	}
	if pj.SchemaVersion != prepareSessionSchemaVersion || pj.Version != intelJobsVersion {
		t.Errorf("jobs-diff header = %+v", pj)
	}

	assertNoPrepareTemp(t, sess)
	snapshotSame(t, before, snapshotIntelTree(t, src))
}

func assertNoPrepareTemp(t *testing.T, sess string) {
	t.Helper()
	entries, err := os.ReadDir(sess)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".cider-prepare-") {
			t.Fatalf("temporary prepare directory left behind: %s", e.Name())
		}
	}
}

func TestPrepareIntelSessionRejects(t *testing.T) {
	src := makePrepareSource(t)

	t.Run("session_inside_root", func(t *testing.T) {
		sess := filepath.Join(src, "sess")
		if err := os.Mkdir(sess, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err == nil {
			t.Fatal("a session directory inside the read-only root was accepted")
		}
	})
	t.Run("session_equals_root", func(t *testing.T) {
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", src}); err == nil {
			t.Fatal("the read-only root accepted as a session directory")
		}
	})
	t.Run("not_private", func(t *testing.T) {
		sess := makePrepareSession(t)
		if err := os.Chmod(sess, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err == nil {
			t.Fatal("a group/other-readable session directory was accepted")
		}
	})
	t.Run("symlinked_session", func(t *testing.T) {
		sess := makePrepareSession(t)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(sess, link); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", link}); err == nil {
			t.Fatal("a symlinked session directory was accepted")
		}
	})
	t.Run("missing_root_copy", func(t *testing.T) {
		sess := makePrepareSession(t)
		if err := os.RemoveAll(filepath.Join(sess, "root")); err != nil {
			t.Fatal(err)
		}
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess}); err == nil {
			t.Fatal("a session without a root/ copy was accepted")
		}
	})
	t.Run("build_mismatch", func(t *testing.T) {
		sess := makePrepareSession(t)
		if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", "25Z9999"}); err == nil {
			t.Fatal("a wrong -expect-build was accepted")
		}
	})
}

// A failure during the commit phase must leave no temp dir, no completion marker
// and the read-only source byte-for-byte unchanged.
func TestPrepareIntelSessionFailureCleansUp(t *testing.T) {
	src := makePrepareSource(t)
	sess := makePrepareSession(t)
	before := snapshotIntelTree(t, src)

	// Turn System/Library/Caches into a symlink so the per-component commit walk
	// refuses to descend, forcing a post-generation failure.
	caches := filepath.Join(sess, "root", "System/Library/Caches")
	outside := filepath.Join(t.TempDir(), "outside-caches")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, caches); err != nil {
		t.Fatal(err)
	}

	if err := prepareSessionCmd([]string{"-root", src, "-session-dir", sess, "-expect-build", testProductBuild}); err == nil {
		t.Fatal("commit through a symlinked Caches directory was accepted")
	}
	assertNoPrepareTemp(t, sess)
	if _, err := os.Stat(filepath.Join(sess, "root", ciderPreparedMarker)); !os.IsNotExist(err) {
		t.Fatalf("a completion marker survived a failed prepare: %v", err)
	}
	snapshotSame(t, before, snapshotIntelTree(t, src))
}
