// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	apfs "github.com/blacktop/go-apfs"
)

// Keep the original x86 cache and its subcaches. The ARM cache rewriter used
// by install is not applicable to Intel guests.
func intelEntries(dir string, entries []apfs.Entry) []apfs.Entry {
	return slices.DeleteFunc(entries, func(e apfs.Entry) bool {
		if dir == "" {
			return e.Name == ".file"
		}
		return dir == macCacheDir && (strings.HasPrefix(e.Name, "aot_shared_cache") ||
			strings.HasPrefix(e.Name, "dyld_shared_cache_arm"))
	})
}

// The launcher selects the named volume from the verified BuildManifest.
// Stored members can be several GB, so give the APFS reader a bounded view.
func extractIntelMember(path, name, dst string) error {
	if filepath.Base(name) != name || !(strings.HasSuffix(name, ".dmg") || strings.HasSuffix(name, ".dmg.aea")) {
		return fmt.Errorf("expected a top-level IPSW disk image")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	z, err := zip.NewReader(f, st.Size())
	if err != nil {
		return err
	}
	a := &localIPSW{source: f, size: st.Size(), members: map[string]*zip.File{}}
	for _, member := range z.File {
		if member.Name == name {
			if a.members[name] != nil {
				return fmt.Errorf("duplicate IPSW volume %s", name)
			}
			a.members[name] = member
		}
	}
	if a.members[name] == nil {
		return fmt.Errorf("missing IPSW volume %s", name)
	}
	if err := os.Mkdir(dst, 0755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dst), ".volume-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	local := filepath.Join(tmp, name)
	var img *image
	if a.isStored(name) {
		src, size, err := a.section(name)
		if err != nil {
			return err
		}
		img, err = openImageSource(local, src, size)
		if err != nil {
			return err
		}
	} else {
		if err := a.extractFile(name, local); err != nil {
			return err
		}
		img, err = openImage(local)
		if err != nil {
			return err
		}
	}
	defer img.Close()
	return extract(img, "", dst, extractOptions{filter: intelEntries}, progressBytes)
}
