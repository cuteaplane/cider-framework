// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"slices"
	"testing"

	apfs "github.com/blacktop/go-apfs"
)

func TestIntelCacheSelection(t *testing.T) {
	want := []apfs.Entry{{Name: "dyld_shared_cache_x86_64"}, {Name: "dyld_shared_cache_x86_64h.01"}}
	all := append(slices.Clone(want), apfs.Entry{Name: "dyld_shared_cache_arm64e.01"}, apfs.Entry{Name: "aot_shared_cache"})
	if got := intelEntries("other", slices.Clone(all)); !slices.Equal(got, all) {
		t.Fatalf("filtered unrelated directory: %v", got)
	}
	if got := intelEntries(macCacheDir, all); !slices.Equal(got, want) {
		t.Fatalf("unexpected Intel cache selection: %v", got)
	}
}
