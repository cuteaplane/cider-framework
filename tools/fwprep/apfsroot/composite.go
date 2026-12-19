package main

// Composite read-only filesystem for -fullroot: presents the sealed System
// volume (SSV) as the root tree, redirects firmlink prefixes to the Data
// volume, overmounts the Cryptex OS/App images at /System/Cryptexes/{OS,App},
// and exposes a real /System/Library/dyld via a relative symlink into the
// Cryptex OS image (the SSV itself has no dyld directory).
//
// Inode identity is (volume, apfs-inode), packed into the StableAttr.Ino so
// hardlinked files in one volume collapse correctly while inode numbers from
// different volumes never collide. Synthesized symlinks get a distinct virtual
// inode namespace, so the dyld alias never shares a directory inode with the
// Cryptex OS tree (astra #637).

import (
	"context"
	"hash/fnv"
	iofs "io/fs"
	"sort"
	"strings"
	"sync"
	"syscall"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/types"
	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

type volIdx int

const (
	volSSV volIdx = iota
	volData
	volCryptOS
	volCryptApp
)

type fsvol struct {
	name string
	r    *apfs.Reader
	mu   sync.Mutex
}

func (v *fsvol) stat(id uint64) (size int64, mode iofs.FileMode, uid, gid uint32, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f, err := v.r.OpenFileID(id)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return f.Size, f.Mode, f.UID, f.GID, nil
}

type mountEntry struct {
	logical string
	vol     volIdx
	sub     string
}

type firmlink struct {
	logical string
	dataSub string
}

type composite struct {
	vols      []*fsvol
	mounts    []mountEntry                 // sorted by descending logical length
	firmlinks []firmlink                   // sorted by descending logical length
	symlinks  map[string]string            // absolute logical path -> relative link target
	dirChild  map[string]map[string]volIdx // parent logical -> child name -> vol
	lnkChild  map[string]map[string]string // parent logical -> child name -> target
	hide      map[string]bool              // absolute logical paths to present as absent
}

func splitLogical(p string) (parent, name string) {
	p = strings.TrimSuffix(p, "/")
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/", strings.TrimPrefix(p, "/")
	}
	return p[:i], p[i+1:]
}

func joinLogical(parent, name string) string {
	if parent == "/" {
		return "/" + name
	}
	return parent + "/" + name
}

func parseFirmlinks(text string) []firmlink {
	var fl []firmlink
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		sys := strings.TrimSpace(parts[0])
		sub := strings.TrimSpace(parts[1])
		if sys == "" || sub == "" {
			continue
		}
		fl = append(fl, firmlink{logical: sys, dataSub: strings.TrimPrefix(sub, "/")})
	}
	return fl
}

func newComposite(ssv, data, cos, capp *fsvol, firmlinksText string) *composite {
	c := &composite{
		vols:     []*fsvol{ssv, data, cos, capp},
		symlinks: map[string]string{"/System/Library/dyld": "../../System/Cryptexes/OS/System/Library/dyld"},
		hide:     map[string]bool{},
	}
	c.mounts = []mountEntry{
		{logical: "/System/Cryptexes/OS", vol: volCryptOS, sub: ""},
		{logical: "/System/Cryptexes/App", vol: volCryptApp, sub: ""},
	}
	sort.Slice(c.mounts, func(i, j int) bool { return len(c.mounts[i].logical) > len(c.mounts[j].logical) })
	c.firmlinks = parseFirmlinks(firmlinksText)
	sort.Slice(c.firmlinks, func(i, j int) bool { return len(c.firmlinks[i].logical) > len(c.firmlinks[j].logical) })

	c.dirChild = map[string]map[string]volIdx{}
	for _, m := range c.mounts {
		p, n := splitLogical(m.logical)
		if c.dirChild[p] == nil {
			c.dirChild[p] = map[string]volIdx{}
		}
		c.dirChild[p][n] = m.vol
	}
	c.lnkChild = map[string]map[string]string{}
	for lp, tgt := range c.symlinks {
		p, n := splitLogical(lp)
		if c.lnkChild[p] == nil {
			c.lnkChild[p] = map[string]string{}
		}
		c.lnkChild[p][n] = tgt
	}
	return c
}

func (c *composite) ino(vol volIdx, id uint64) uint64 {
	return uint64(vol)<<56 | (id & 0x00FFFFFFFFFFFFFF)
}

func (c *composite) symIno(logical string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(logical))
	return 0xFF00000000000000 | (h.Sum64() & 0x00FFFFFFFFFFFFFF)
}

// route resolves an absolute logical path to (volume, subpath-within-volume).
// A synthesized symlink returns isSym=true with its relative target.
func (c *composite) route(logical string) (vol volIdx, sub string, isSym bool, target string) {
	if tgt, ok := c.symlinks[logical]; ok {
		return 0, "", true, tgt
	}
	for _, m := range c.mounts {
		if logical == m.logical {
			return m.vol, m.sub, false, ""
		}
		if strings.HasPrefix(logical, m.logical+"/") {
			return m.vol, strings.TrimPrefix(m.sub+logical[len(m.logical):], "/"), false, ""
		}
	}
	for _, f := range c.firmlinks {
		if logical == f.logical {
			return volData, f.dataSub, false, ""
		}
		if strings.HasPrefix(logical, f.logical+"/") {
			return volData, strings.TrimPrefix(f.dataSub+logical[len(f.logical):], "/"), false, ""
		}
	}
	return volSSV, strings.TrimPrefix(logical, "/"), false, ""
}

// ---- node ------------------------------------------------------------------

type cnode struct {
	fs.Inode
	c       *composite
	logical string
	vol     volIdx
	id      uint64
	typ     uint16
	link    string // non-empty => synthesized symlink, no backing inode
}

func (n *cnode) v() *fsvol { return n.c.vols[n.vol] }

func (n *cnode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	if n.link != "" {
		out.Mode = syscall.S_IFLNK | 0o777
		out.Size = uint64(len(n.link))
		out.Nlink = 1
		out.Uid, out.Gid = 0, 0
		return 0
	}
	size, mode, uid, gid, err := n.v().stat(n.id)
	if err != nil {
		out.Mode = dtToSysMode(n.typ)
		return 0
	}
	out.Mode = toSysMode(mode)
	out.Size = uint64(size)
	out.Uid, out.Gid = uid, gid
	if mode.IsDir() {
		out.Nlink = 2
	} else {
		out.Nlink = 1
	}
	return 0
}

func (n *cnode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	childLogical := joinLogical(n.logical, name)
	if n.c.hide[childLogical] {
		return nil, syscall.ENOENT
	}
	vol, sub, isSym, tgt := n.c.route(childLogical)
	if isSym {
		child := &cnode{c: n.c, logical: childLogical, link: tgt, typ: uint16(types.DT_LNK)}
		out.Mode = syscall.S_IFLNK | 0o777
		out.Size = uint64(len(tgt))
		return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFLNK, Ino: n.c.symIno(childLogical)}), 0
	}
	v := n.c.vols[vol]
	v.mu.Lock()
	ent, err := v.r.Lookup(sub)
	v.mu.Unlock()
	if err != nil {
		return nil, syscall.ENOENT
	}
	child := &cnode{c: n.c, logical: childLogical, vol: vol, id: ent.ID, typ: ent.Type}
	modeType := dtToSysMode(ent.Type)
	if size, mode, uid, gid, e := v.stat(ent.ID); e == nil {
		out.Mode = toSysMode(mode)
		out.Size = uint64(size)
		out.Uid, out.Gid = uid, gid
	} else {
		out.Mode = modeType
	}
	return n.NewInode(ctx, child, fs.StableAttr{Mode: modeType, Ino: n.c.ino(vol, ent.ID)}), 0
}

// childInfo resolves a child's (ino, mode) exactly as Lookup would, so that
// readdir's d_ino always matches lstat's st_ino even across firmlink/mount
// redirects (astra #640).
func (n *cnode) childInfo(logical string) (uint64, uint32, bool) {
	vol, sub, isSym, _ := n.c.route(logical)
	if isSym {
		return n.c.symIno(logical), syscall.S_IFLNK, true
	}
	v := n.c.vols[vol]
	v.mu.Lock()
	e, err := v.r.Lookup(sub)
	v.mu.Unlock()
	if err != nil {
		return 0, 0, false
	}
	return n.c.ino(vol, e.ID), dtToSysMode(e.Type), true
}

func (n *cnode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	vol, sub, isSym, _ := n.c.route(n.logical)
	if isSym {
		return nil, syscall.ENOTDIR
	}
	v := n.c.vols[vol]
	v.mu.Lock()
	dirEnt, err := v.r.Lookup(sub)
	var ents []apfs.Entry
	if err == nil {
		ents, err = v.r.ReadDirID(dirEnt.ID)
	}
	v.mu.Unlock()
	if err != nil {
		return nil, errnoOf(err)
	}
	byName := make(map[string]fuse.DirEntry, len(ents)+4)
	for _, e := range ents {
		if n.c.hide[joinLogical(n.logical, e.Name)] {
			continue
		}
		byName[e.Name] = fuse.DirEntry{Name: e.Name, Mode: dtToSysMode(e.Type), Ino: n.c.ino(vol, e.ID)}
	}
	// Ensure overridden/synthesized children are present even if the base
	// directory does not list them (e.g. /System/Library/dyld).
	for name := range n.c.dirChild[n.logical] {
		if _, ok := byName[name]; !ok {
			byName[name] = fuse.DirEntry{Name: name}
		}
	}
	for name := range n.c.lnkChild[n.logical] {
		if _, ok := byName[name]; !ok {
			byName[name] = fuse.DirEntry{Name: name}
		}
	}
	// Reconcile d_ino / mode for children that route to another volume or are
	// synthesized, so readdir agrees with lookup.
	for name, de := range byName {
		cl := joinLogical(n.logical, name)
		cv, _, csym, _ := n.c.route(cl)
		if csym {
			de.Mode = syscall.S_IFLNK
			de.Ino = n.c.symIno(cl)
			byName[name] = de
			continue
		}
		if cv != vol {
			if ino, mode, ok := n.childInfo(cl); ok {
				de.Ino = ino
				de.Mode = mode
				byName[name] = de
			}
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	list := make([]fuse.DirEntry, 0, len(names))
	for _, name := range names {
		list = append(list, byName[name])
	}
	return fs.NewListDirStream(list), 0
}

func (n *cnode) Readlink(ctx context.Context) ([]byte, syscall.Errno) {
	if n.link != "" {
		return []byte(n.link), 0
	}
	n.v().mu.Lock()
	tgt, err := n.v().r.Readlink(n.id)
	n.v().mu.Unlock()
	if err != nil {
		return nil, errnoOf(err)
	}
	return []byte(tgt), 0
}

func (n *cnode) Access(ctx context.Context, mask uint32) syscall.Errno { return 0 }

func (n *cnode) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&uint32(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_APPEND|syscall.O_CREAT|syscall.O_TRUNC) != 0 {
		return nil, 0, syscall.EROFS
	}
	n.v().mu.Lock()
	f, err := n.v().r.OpenFileID(n.id)
	n.v().mu.Unlock()
	if err != nil {
		return nil, 0, errnoOf(err)
	}
	return &fileHandle{f: f}, fuse.FOPEN_KEEP_CACHE, 0
}

func (n *cnode) Read(ctx context.Context, fh fs.FileHandle, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	h, ok := fh.(*fileHandle)
	if !ok || h == nil || h.f == nil {
		return nil, syscall.EIO
	}
	h.mu.Lock()
	nr, err := h.f.ReadAt(dest, off)
	h.mu.Unlock()
	if err != nil && !isEOF(err) {
		return nil, syscall.EIO
	}
	return fuse.ReadResultData(dest[:nr]), 0
}
