// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	iofs "io/fs"
	"testing"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/types"
	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

// LOOKUP can populate the Linux inode cache without a subsequent GETATTR.
// Exercise the actual composite node operations without a mount or firmware.
func TestLookupMatchesGetattr(t *testing.T) {
	v := &fsvol{}
	c := newComposite(v, nil, nil, nil, "")
	parent := &cnode{c: c, logical: "/System/Library", vol: volSSV, id: 10, typ: uint16(types.DT_DIR)}
	fs.NewNodeFS(parent, &fs.Options{})
	d := &dirList{byName: make(map[string]apfs.Entry)}
	c.dirs.m.Add(dirKey{volSSV, parent.id}, d)
	for _, tc := range []struct {
		name  string
		id    uint64
		typ   uint16
		mode  iofs.FileMode
		links uint32
	}{
		{"file", 11, uint16(types.DT_REG), 0644, 1},
		{"directory", 12, uint16(types.DT_DIR), iofs.ModeDir | 0755, 2},
		{"link", 13, uint16(types.DT_LNK), iofs.ModeSymlink | 0777, 1},
		{"dyld", 0, 0, 0, 1}, // synthesized alias
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.id != 0 {
				d.byName[tc.name] = apfs.Entry{ID: tc.id, Name: tc.name, Type: tc.typ}
				v.statCache.Add(tc.id, statEntry{size: 17, mode: tc.mode, uid: 50, gid: 20})
			}
			var entry fuse.EntryOut
			child, errno := parent.Lookup(context.Background(), tc.name, &entry)
			if errno != 0 {
				t.Fatal(errno)
			}
			var attr fuse.AttrOut
			if errno := child.Operations().(*cnode).Getattr(context.Background(), nil, &attr); errno != 0 {
				t.Fatal(errno)
			}
			if entry.Nlink != tc.links || attr.Nlink != tc.links || entry.Mode != attr.Mode || entry.Size != attr.Size || entry.Owner != attr.Owner {
				t.Fatalf("lookup %+v, getattr %+v, expected %d links", entry.Attr, attr.Attr, tc.links)
			}
		})
	}
}

type unavailableStat struct{}

func (unavailableStat) stat(uint64) (int64, iofs.FileMode, uint32, uint32, error) {
	return 0, 0, 0, 0, iofs.ErrNotExist
}

func TestFallbackEntryRemainsLinked(t *testing.T) {
	for typ, links := range map[uint16]uint32{uint16(types.DT_REG): 1, uint16(types.DT_LNK): 1, uint16(types.DT_DIR): 2} {
		var out fuse.Attr
		fillInodeAttr(&out, unavailableStat{}, 10, typ)
		if out.Mode != dtToSysMode(typ) || out.Nlink != links {
			t.Errorf("type %d: mode %#o, links %d", typ, out.Mode, out.Nlink)
		}
	}
}
