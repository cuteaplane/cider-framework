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
	lru "github.com/hashicorp/golang-lru/v2"
)

type volIdx int

const (
	volSSV volIdx = iota
	volData
	volCryptOS
	volCryptApp
)

type statEntry struct {
	size int64
	mode iofs.FileMode
	uid  uint32
	gid  uint32
}

type fsvol struct {
	name      string
	r         *apfs.Reader
	mu        sync.Mutex
	statCache *lru.Cache[uint64, statEntry]
}

const statCacheCap = 16384

func (v *fsvol) stat(id uint64) (size int64, mode iofs.FileMode, uid, gid uint32, err error) {
	if v.statCache != nil {
		if s, ok := v.statCache.Get(id); ok {
			return s.size, s.mode, s.uid, s.gid, nil
		}
	}
	v.mu.Lock()
	f, err := v.r.OpenFileID(id)
	v.mu.Unlock()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if v.statCache != nil {
		v.statCache.Add(id, statEntry{size: f.Size, mode: f.Mode, uid: f.UID, gid: f.GID})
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
	dirs      *dirCache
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
	vols := []*fsvol{ssv, data, cos, capp}
	for _, v := range vols {
		if v != nil && v.statCache == nil {
			v.statCache, _ = lru.New[uint64, statEntry](statCacheCap)
		}
	}
	c := &composite{
		vols:     vols,
		symlinks: map[string]string{"/System/Library/dyld": "../../System/Cryptexes/OS/System/Library/dyld"},
		hide:     map[string]bool{},
		dirs:     newDirCache(),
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

type dirKey struct {
	vol volIdx
	id  uint64
}

type dirList struct {
	entries []apfs.Entry
	byName  map[string]apfs.Entry
}

// dirCacheMax bounds how many directory listings are cached. A full-root boot
// enumerates most of the tree, so an unbounded cache grows to millions of
// entries; the hot set (bundle search dirs) is small and revisited, so a
// bounded LRU keeps the benefit while capping memory.
const dirCacheMax = 8192

type dirCache struct {
	mu sync.Mutex
	m  *lru.Cache[dirKey, *dirList]
}

func newDirCache() *dirCache {
	c, _ := lru.New[dirKey, *dirList](dirCacheMax)
	return &dirCache{m: c}
}

// getDir returns directory inode id on volume vol, listing it once and caching
// the result in a bounded LRU. CFBundle-style enumeration revisits the same
// directories many times; without this cache every metadata op re-walks the
// full path from the volume root and re-scans large directories.
func (c *composite) getDir(vol volIdx, id uint64) (*dirList, error) {
	k := dirKey{vol: vol, id: id}
	c.dirs.mu.Lock()
	if dl, ok := c.dirs.m.Get(k); ok {
		c.dirs.mu.Unlock()
		return dl, nil
	}
	c.dirs.mu.Unlock()
	v := c.vols[vol]
	v.mu.Lock()
	ents, err := v.r.ReadDirID(id)
	v.mu.Unlock()
	if err != nil {
		return nil, err
	}
	built := &dirList{entries: ents, byName: make(map[string]apfs.Entry, len(ents))}
	for _, e := range ents {
		built.byName[e.Name] = e
	}
	c.dirs.mu.Lock()
	if existing, ok := c.dirs.m.Get(k); ok {
		built = existing
	} else {
		c.dirs.m.Add(k, built)
	}
	c.dirs.mu.Unlock()
	return built, nil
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
		out.Uid, out.Gid = mapOwner(0, 0)
		return 0
	}
	size, mode, uid, gid, err := n.v().stat(n.id)
	if err != nil {
		out.Mode = dtToSysMode(n.typ)
		out.Uid, out.Gid = mapOwner(0, 0)
		return 0
	}
	out.Mode = toSysMode(mode)
	out.Size = uint64(size)
	out.Uid, out.Gid = mapOwner(uid, gid)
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
	cvol, csub, isSym, tgt := n.c.route(childLogical)
	if isSym {
		child := &cnode{c: n.c, logical: childLogical, link: tgt, typ: uint16(types.DT_LNK)}
		out.Mode = syscall.S_IFLNK | 0o777
		out.Size = uint64(len(tgt))
		out.Uid, out.Gid = mapOwner(0, 0)
		return n.NewInode(ctx, child, fs.StableAttr{Mode: syscall.S_IFLNK, Ino: n.c.symIno(childLogical)}), 0
	}
	// Fast path: the child stays on the parent's volume, so a single cached
	// scan of the parent directory resolves it. Only firmlink/mount boundaries
	// cross into another volume and pay a one-time path lookup.
	var ent apfs.Entry
	if cvol == n.vol {
		dl, err := n.c.getDir(n.vol, n.id)
		if err != nil {
			return nil, errnoOf(err)
		}
		e, ok := dl.byName[name]
		if !ok {
			return nil, syscall.ENOENT
		}
		ent = e
	} else {
		v := n.c.vols[cvol]
		v.mu.Lock()
		e, err := v.r.Lookup(csub)
		v.mu.Unlock()
		if err != nil {
			return nil, syscall.ENOENT
		}
		ent = e
	}
	child := &cnode{c: n.c, logical: childLogical, vol: cvol, id: ent.ID, typ: ent.Type}
	modeType := dtToSysMode(ent.Type)
	if size, mode, uid, gid, e := n.c.vols[cvol].stat(ent.ID); e == nil {
		out.Mode = toSysMode(mode)
		out.Size = uint64(size)
		out.Uid, out.Gid = mapOwner(uid, gid)
	} else {
		out.Mode = modeType
		out.Uid, out.Gid = mapOwner(0, 0)
	}
	return n.NewInode(ctx, child, fs.StableAttr{Mode: modeType, Ino: n.c.ino(cvol, ent.ID)}), 0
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
	if n.link != "" {
		return nil, syscall.ENOTDIR
	}
	dl, err := n.c.getDir(n.vol, n.id)
	if err != nil {
		return nil, errnoOf(err)
	}
	byName := make(map[string]fuse.DirEntry, len(dl.entries)+4)
	for _, e := range dl.entries {
		if n.c.hide[joinLogical(n.logical, e.Name)] {
			continue
		}
		byName[e.Name] = fuse.DirEntry{Name: e.Name, Mode: dtToSysMode(e.Type), Ino: n.c.ino(n.vol, e.ID)}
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
		if cv != n.vol {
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

// lazyFileHandle 延迟到内核页缓存未命中真正触发 Read 时才加锁打开 APFS 文件，
// 配合 FOPEN_KEEP_CACHE 使热文件的重复 open/read/close 达到零锁、零 APFS B-Tree 磁盘扫描。
type lazyFileHandle struct {
	v  *fsvol
	id uint64
	mu sync.Mutex
	f  *apfs.File
}

func (n *cnode) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&uint32(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_APPEND|syscall.O_CREAT|syscall.O_TRUNC) != 0 {
		return nil, 0, syscall.EROFS
	}
	return &lazyFileHandle{v: n.v(), id: n.id}, fuse.FOPEN_KEEP_CACHE, 0
}

func (n *cnode) Read(ctx context.Context, fh fs.FileHandle, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	h, ok := fh.(*lazyFileHandle)
	if !ok || h == nil {
		return nil, syscall.EIO
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.f == nil {
		h.v.mu.Lock()
		f, err := h.v.r.OpenFileID(h.id)
		h.v.mu.Unlock()
		if err != nil {
			return nil, errnoOf(err)
		}
		h.f = f
	}
	nr, err := h.f.ReadAt(dest, off)
	if err != nil && !isEOF(err) {
		return nil, syscall.EIO
	}
	return fuse.ReadResultData(dest[:nr]), 0
}
