// SPDX-License-Identifier: GPL-3.0-or-later

package main

// Session-side launchd job pruning for Phase 2 task B.
//
// launchd does not answer a Mach lookup for a registered job whose executable
// is missing: it starts a setup event, logs "Could not find and/or execute
// program", and the client waits for a reply that never comes. A synchronous
// caller (CoreServices/DiskArbitration, CFBundle, powerd's resource hints, ...)
// then blocks forever. pruneMacLaunchd already deletes such jobs from an
// offline macOS image, but the Intel session copy is built from a stale cache
// without that pass; this applies the same stat rule to the private session
// root, resolving programs against both the session copy and the read-only
// source root whose directories are bind-mounted over it at boot.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/blacktop/go-plist"
)

// pruneIntelSessionMissingProgramJobs removes LaunchDaemons/LaunchAgents jobs
// whose program is absent from both sessionRoot and sourceRoot. It edits the
// binary launchd cache and removes the matching on-disk plist copies in the
// session root only; the source root is never modified. It returns the number
// of jobs removed.
func pruneIntelSessionMissingProgramJobs(sessionRoot, sourceRoot string) (int, error) {
	cachePath := filepath.Join(sessionRoot, "System/Library/xpc/launchd.plist")
	raw, err := os.ReadFile(cachePath)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return 0, fmt.Errorf("parse %s: %w", cachePath, err)
	}

	removed := 0
	for _, section := range []string{"LaunchDaemons", "LaunchAgents"} {
		jobs, _ := doc[section].(map[string]any)
		if jobs == nil {
			continue
		}
		keys := make([]string, 0, len(jobs))
		for key := range jobs {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			job, _ := jobs[key].(map[string]any)
			if job == nil {
				continue
			}
			prog := macJobProgram(job)
			if prog == "" {
				continue
			}
			if intelSessionProgramExists(sessionRoot, sourceRoot, prog) {
				continue
			}
			delete(jobs, key)
			removed++
			// Drop the on-disk copy in the writable session root too, so the
			// two representations launchd may consult agree.
			if strings.HasPrefix(key, "/") {
				_ = os.Remove(filepath.Join(sessionRoot, filepath.FromSlash(strings.TrimPrefix(key, "/"))))
			}
		}
	}
	if removed == 0 {
		return 0, nil
	}

	mode := fs.FileMode(0o644)
	if st, serr := os.Stat(cachePath); serr == nil {
		mode = st.Mode().Perm()
	}
	out, err := plist.Marshal(doc, plist.BinaryFormat)
	if err != nil {
		return 0, fmt.Errorf("marshal %s: %w", cachePath, err)
	}
	if err := writeFileAtomicMode(cachePath, out, mode); err != nil {
		return 0, fmt.Errorf("write %s: %w", cachePath, err)
	}
	return removed, nil
}

// intelSessionProgramExists reports whether prog (an absolute guest path) is a
// regular file reachable through the writable session root or the read-only
// source root the harness bind-mounts over it.
func intelSessionProgramExists(sessionRoot, sourceRoot, prog string) bool {
	if !strings.HasPrefix(prog, "/") {
		// A relative program is resolved against launchd's working directory;
		// leave such jobs alone rather than guessing.
		return true
	}
	rel := strings.TrimPrefix(prog, "/")
	if rel == "" {
		return true
	}
	for _, root := range []string{sessionRoot, sourceRoot} {
		if root == "" {
			continue
		}
		if st, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}
