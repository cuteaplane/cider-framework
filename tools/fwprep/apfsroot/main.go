// apfsroot mounts an APFS volume (or a nested Cryptex dmg image) read-only via FUSE.
//
// It reuses the proven fast APFS reader (blacktop/go-apfs fork) and only ever
// reads the underlying device O_RDONLY. When mounting one volume out of a
// multi-volume container it rewrites nx_fs_oid[] in the in-memory read buffer of
// the container superblock (block 0) and the checkpoint descriptor area only, so
// the NXSB superblocks of nested images stored as file data are never touched.
//
// Modes:
//
//	apfsroot -dev /dev/nvme0n1p5 -oid 0x5b1      -mnt /mnt/ssv
//	apfsroot -dev /dev/nvme0n1p5 -oid 0x402      -mnt /mnt/data
//	apfsroot -dev /dev/nvme0n1p5 -cryptex os     -mnt /mnt/crypt_os
//	apfsroot -dev /dev/nvme0n1p5 -cryptex app    -mnt /mnt/crypt_app
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"log"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/types"
	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

var le = binary.LittleEndian

// ---- device / restricted single-volume patcher -----------------------------

type device struct {
	f         *os.File
	size      int64
	descBase  uint64
	descCount uint64
}

func isNXSB(b []byte) bool {
	return len(b) >= 4096 && string(b[32:36]) == "NXSB" && le.Uint32(b[36:]) == 4096
}

func patchNXSB(b []byte, oid uint64) {
	for i := 0; i < 100; i++ {
		le.PutUint64(b[184+i*8:], 0)
	}
	le.PutUint64(b[184:], oid)
	le.PutUint64(b[0:8], types.CreateChecksum(b[8:]))
}

func openDevice(path string) (*device, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil || size <= 0 {
		f.Close()
		return nil, fmt.Errorf("seek size: %w", err)
	}
	b := make([]byte, 4096)
	if _, err := f.ReadAt(b, 0); err != nil {
		f.Close()
		return nil, err
	}
	if !isNXSB(b) {
		f.Close()
		return nil, fmt.Errorf("%s block0 is not an NXSB container superblock", path)
	}
	return &device{
		f:         f,
		size:      size,
		descBase:  le.Uint64(b[112:]),
		descCount: uint64(le.Uint32(b[104:])),
	}, nil
}

// patchable reports whether absolute block index idx is a container NXSB that
// may be rewritten: block 0, or a checkpoint descriptor block. File-data blocks
// (which may embed a nested image's own NXSB) are never patched.
func (d *device) patchable(idx uint64) bool {
	return idx == 0 || (idx >= d.descBase && idx < d.descBase+d.descCount)
}

type oidReader struct {
	d   *device
	oid uint64
}

func (o *oidReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := o.d.f.ReadAt(p, off)
	if off%4096 == 0 {
		for base := 0; base+4096 <= n; base += 4096 {
			idx := uint64((off + int64(base)) / 4096)
			if o.d.patchable(idx) && isNXSB(p[base:base+4096]) && types.VerifyChecksum(p[base:base+4096]) {
				patchNXSB(p[base:base+4096], o.oid)
			}
		}
	}
	return n, err
}

func (d *device) openVolume(oid uint64) (*apfs.Reader, error) {
	return apfs.OpenReader(&oidReader{d: d, oid: oid}, d.size)
}

func findCryptexUUID(pre *apfs.Reader) (string, error) {
	ents, err := pre.ReadDirID(types.ROOT_DIR_INO_NUM)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		if e.Type != uint16(types.DT_DIR) {
			continue
		}
		if _, err := pre.Lookup(e.Name + "/cryptex1/current/os.dmg"); err == nil {
			return e.Name, nil
		}
	}
	return "", fmt.Errorf("no cryptex1/current/os.dmg directory found on preboot volume")
}

func openCryptex(d *device, prebootOID uint64, which, uuidDir string) (*apfs.Reader, error) {
	name := "os.dmg"
	switch which {
	case "os":
	case "app":
		name = "app.dmg"
	default:
		return nil, fmt.Errorf("bad -cryptex %q (want os|app)", which)
	}
	pre, err := d.openVolume(prebootOID)
	if err != nil {
		return nil, fmt.Errorf("open preboot volume 0x%x: %w", prebootOID, err)
	}
	dir := uuidDir
	if dir == "" {
		dir, err = findCryptexUUID(pre)
		if err != nil {
			return nil, err
		}
	}
	p := dir + "/cryptex1/current/" + name
	ent, err := pre.Lookup(p)
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", p, err)
	}
	dmg, err := pre.OpenFileID(ent.ID)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", p, err)
	}
	log.Printf("cryptex %s size=%d bytes", p, dmg.Size)
	return apfs.OpenReader(dmg, dmg.Size)
}

// ---- FUSE node -------------------------------------------------------------

type volume struct {
	name string
	r    *apfs.Reader
	mu   sync.Mutex // guards every Reader metadata call (Reader is not concurrent-safe)
}

func (v *volume) stat(id uint64) (size int64, mode iofs.FileMode, uid, gid uint32, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f, err := v.r.OpenFileID(id)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return f.Size, f.Mode, f.UID, f.GID, nil
}

type node struct {
	fs.Inode
	vol *volume
	id  uint64
	typ uint16
}

func dtToSysMode(t uint16) uint32 {
	switch t {
	case uint16(types.DT_DIR):
		return syscall.S_IFDIR
	case uint16(types.DT_LNK):
		return syscall.S_IFLNK
	case uint16(types.DT_REG):
		return syscall.S_IFREG
	case uint16(types.DT_FIFO):
		return syscall.S_IFIFO
	case uint16(types.DT_SOCK):
		return syscall.S_IFSOCK
	case uint16(types.DT_CHR):
		return syscall.S_IFCHR
	case uint16(types.DT_BLK):
		return syscall.S_IFBLK
	default:
		return syscall.S_IFREG
	}
}

func toSysMode(m iofs.FileMode) uint32 {
	s := uint32(m.Perm())
	switch {
	case m.IsDir():
		s |= syscall.S_IFDIR
	case m&iofs.ModeSymlink != 0:
		s |= syscall.S_IFLNK
	case m&iofs.ModeSocket != 0:
		s |= syscall.S_IFSOCK
	case m&iofs.ModeNamedPipe != 0:
		s |= syscall.S_IFIFO
	case m&iofs.ModeDevice != 0 && m&iofs.ModeCharDevice != 0:
		s |= syscall.S_IFCHR
	case m&iofs.ModeDevice != 0:
		s |= syscall.S_IFBLK
	default:
		s |= syscall.S_IFREG
	}
	if m&iofs.ModeSetuid != 0 {
		s |= syscall.S_ISUID
	}
	if m&iofs.ModeSetgid != 0 {
		s |= syscall.S_ISGID
	}
	if m&iofs.ModeSticky != 0 {
		s |= syscall.S_ISVTX
	}
	return s
}

func errnoOf(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	if os.IsNotExist(err) {
		return syscall.ENOENT
	}
	return syscall.EIO
}

var (
	// hostUIDMap 开启时将 FUSE 导出的所有 inode 属主映射为当前挂载用户，
	// 以便非特权 bwrap --unshare-user --overlay 对任意深度的只读目录执行内核 overlayfs copy-up。
	hostUIDMap bool
	hostUID    uint32
	hostGID    uint32
)

func mapOwner(uid, gid uint32) (uint32, uint32) {
	if hostUIDMap {
		return hostUID, hostGID
	}
	return uid, gid
}

// LOOKUP populates the kernel's attribute cache just like GETATTR. A live
// entry with zero links would look unlinked to an EVFILT_VNODE watcher.
type inodeStatSource interface {
	stat(id uint64) (int64, iofs.FileMode, uint32, uint32, error)
}

func fillInodeAttr(out *fuse.Attr, v inodeStatSource, id uint64, typ uint16) {
	size, mode, uid, gid, err := v.stat(id)
	if err != nil {
		out.Mode = dtToSysMode(typ)
		out.Uid, out.Gid = mapOwner(0, 0)
	} else {
		out.Mode = toSysMode(mode)
		out.Size = uint64(size)
		out.Uid, out.Gid = mapOwner(uid, gid)
	}
	out.Nlink = 1
	if out.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		out.Nlink = 2
	}
}

func (n *node) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	fillInodeAttr(&out.Attr, n.vol, n.id, n.typ)
	return 0
}

func (n *node) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	n.vol.mu.Lock()
	ents, err := n.vol.r.ReadDirID(n.id)
	n.vol.mu.Unlock()
	if err != nil {
		return nil, errnoOf(err)
	}
	var found *apfs.Entry
	for i := range ents {
		if ents[i].Name == name {
			found = &ents[i]
			break
		}
	}
	if found == nil {
		return nil, syscall.ENOENT
	}
	child := &node{vol: n.vol, id: found.ID, typ: found.Type}
	modeType := dtToSysMode(found.Type)
	fillInodeAttr(&out.Attr, child.vol, child.id, child.typ)
	inode := n.NewInode(ctx, child, fs.StableAttr{Mode: modeType, Ino: found.ID})
	return inode, 0
}

func (n *node) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	n.vol.mu.Lock()
	ents, err := n.vol.r.ReadDirID(n.id)
	n.vol.mu.Unlock()
	if err != nil {
		return nil, errnoOf(err)
	}
	list := make([]fuse.DirEntry, 0, len(ents))
	for _, e := range ents {
		list = append(list, fuse.DirEntry{Name: e.Name, Mode: dtToSysMode(e.Type), Ino: e.ID})
	}
	return fs.NewListDirStream(list), 0
}

func (n *node) Readlink(ctx context.Context) ([]byte, syscall.Errno) {
	n.vol.mu.Lock()
	tgt, err := n.vol.r.Readlink(n.id)
	n.vol.mu.Unlock()
	if err != nil {
		return nil, errnoOf(err)
	}
	return []byte(tgt), 0
}

func (n *node) Access(ctx context.Context, mask uint32) syscall.Errno {
	return 0
}

// fileHandle carries one opened apfs.File; each Open makes its own, so reads on
// different handles never share mutable reader state.
type fileHandle struct {
	mu sync.Mutex
	f  *apfs.File
}

func (h *fileHandle) Release(ctx context.Context) syscall.Errno { return 0 }

func (n *node) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&uint32(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_APPEND|syscall.O_CREAT|syscall.O_TRUNC) != 0 {
		return nil, 0, syscall.EROFS
	}
	n.vol.mu.Lock()
	f, err := n.vol.r.OpenFileID(n.id)
	n.vol.mu.Unlock()
	if err != nil {
		return nil, 0, errnoOf(err)
	}
	return &fileHandle{f: f}, fuse.FOPEN_KEEP_CACHE, 0
}

func (n *node) Read(ctx context.Context, fh fs.FileHandle, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	h, ok := fh.(*fileHandle)
	if !ok || h == nil || h.f == nil {
		return nil, syscall.EIO
	}
	h.mu.Lock()
	nr, err := h.f.ReadAt(dest, off)
	h.mu.Unlock()
	if err != nil && err != io.EOF {
		return nil, syscall.EIO
	}
	return fuse.ReadResultData(dest[:nr]), 0
}

// ---- main ------------------------------------------------------------------

func parseOID(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
		base = 16
	}
	return strconv.ParseUint(s, base, 64)
}

func isEOF(err error) bool { return err == io.EOF }

func serve(root fs.InodeEmbedder, label, mnt string, debug, defaultPerms bool) error {
	// The tree is immutable for the life of the mount, so cache attrs, positive
	// dentries, and negative lookups aggressively: CFBundle/LaunchServices/Finder
	// re-stat and probe missing .lproj/.plist paths thousands of times and should
	// hit the Linux kernel VFS cache instead of taking the FUSE reader lock.
	ttl := 1 * time.Hour
	mopts := fuse.MountOptions{
		FsName:  "apfsroot",
		Name:    "apfsroot",
		Options: []string{"ro"},
		Debug:   debug,
	}
	if defaultPerms {
		mopts.Options = append(mopts.Options, "default_permissions")
	}
	opts := &fs.Options{
		MountOptions:    mopts,
		NullPermissions: !defaultPerms,
		AttrTimeout:     &ttl,
		EntryTimeout:    &ttl,
		NegativeTimeout: &ttl,
	}
	server, err := fs.Mount(mnt, root, opts)
	if err != nil {
		return fmt.Errorf("mount %s: %w", mnt, err)
	}
	log.Printf("mounted %s (read-only) at %s", label, mnt)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-ch
		_ = server.Unmount()
	}()
	server.Wait()
	return nil
}

func readVolFile(r *apfs.Reader, path string) (string, error) {
	e, err := r.Lookup(path)
	if err != nil {
		return "", err
	}
	f, err := r.OpenFileID(e.ID)
	if err != nil {
		return "", err
	}
	buf := make([]byte, f.Size)
	if f.Size > 0 {
		if _, err := f.ReadAt(buf, 0); err != nil && err != io.EOF {
			return "", err
		}
	}
	return string(buf), nil
}

// readVolFileSoft reads a file from a volume, returning "" instead of an error
// (used for non-critical cross-checks).
func readVolFileSoft(r *apfs.Reader, path string) string {
	s, err := readVolFile(r, path)
	if err != nil {
		return ""
	}
	return s
}

// plistString returns the <string> value following <key>key</key> in an XML
// plist, or "" if absent. It is deliberately minimal (no full plist decoder)
// and only used to read ProductBuildVersion.
func plistString(text, key string) string {
	needle := "<key>" + key + "</key>"
	i := strings.Index(text, needle)
	if i < 0 {
		return ""
	}
	rest := text[i+len(needle):]
	start := strings.Index(rest, "<string>")
	if start < 0 {
		return ""
	}
	start += len("<string>")
	end := strings.Index(rest[start:], "</string>")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[start : start+end])
}

func main() {
	dev := flag.String("dev", "/dev/nvme0n1p5", "APFS container block device")
	oidStr := flag.String("oid", "", "volume OID to mount (e.g. 0x5b1)")
	cryptex := flag.String("cryptex", "", "mount nested Cryptex image: os|app")
	fullroot := flag.Bool("fullroot", false, "merged root: SSV + Data firmlinks + Cryptex OS/App + real dyld")
	hideSepShim := flag.Bool("hide-sep-shim", false, "present the non-SEP Intel platform: hide usr/libexec/init_data_protection only when it is a symlink to the arm64e-only seputil, so launchd treats the data-protection boot task as an optional absent task (faithful to fwprep dropIntelSEPBootTaskProgram; a real x86_64 program is left in place)")
	prebootOID := flag.String("preboot-oid", "0x584", "preboot volume OID (for -cryptex / -fullroot)")
	uuidDir := flag.String("uuid", "", "preboot UUID dir (auto-detected if empty)")
	mnt := flag.String("mnt", "", "mountpoint (must exist)")
	debug := flag.Bool("debug", false, "verbose FUSE logging")
	defaultPerms := flag.Bool("default-permissions", false, "enforce owner/mode on access (default off: guest runs in a user namespace where uid 0 maps to the host user, so kernel permission checks would deny root-owned 0600 system files)")
	hostUIDFlag := flag.Bool("host-uid", os.Geteuid() != 0, "map exported FUSE uid/gid to the mounting host user so unprivileged userns overlayfs can copy-up lower directories")
	flag.Parse()

	hostUIDMap = *hostUIDFlag
	hostUID = uint32(os.Getuid())
	hostGID = uint32(os.Getgid())

	if *mnt == "" {
		log.Fatal("-mnt is required")
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	d, err := openDevice(*dev)
	if err != nil {
		log.Fatalf("open device %s: %v", *dev, err)
	}
	poid, err := parseOID(*prebootOID)
	if err != nil {
		log.Fatalf("bad -preboot-oid %q: %v", *prebootOID, err)
	}

	var root fs.InodeEmbedder
	var label string
	switch {
	case *fullroot:
		ssv, err := d.openVolume(0x5b1)
		if err != nil {
			log.Fatalf("open System(0x5b1): %v", err)
		}
		data, err := d.openVolume(0x402)
		if err != nil {
			log.Fatalf("open Data(0x402): %v", err)
		}
		cos, err := openCryptex(d, poid, "os", *uuidDir)
		if err != nil {
			log.Fatalf("open Cryptex OS: %v", err)
		}
		capp, err := openCryptex(d, poid, "app", *uuidDir)
		if err != nil {
			log.Fatalf("open Cryptex App: %v", err)
		}
		ftext, err := readVolFile(ssv, "usr/share/firmlinks")
		if err != nil {
			log.Fatalf("read /usr/share/firmlinks from SSV: %v", err)
		}
		c := newComposite(
			&fsvol{name: "ssv", r: ssv},
			&fsvol{name: "data", r: data},
			&fsvol{name: "crypt_os", r: cos},
			&fsvol{name: "crypt_app", r: capp},
			ftext,
		)
		// Cross-check that the sealed System volume and the Cryptex OS image are
		// the same macOS build: /System comes from the SSV while the dyld cache and
		// system frameworks come from Cryptex, so a mismatch would mix builds.
		ssvBuild := plistString(readVolFileSoft(ssv, "System/Library/CoreServices/SystemVersion.plist"), "ProductBuildVersion")
		cosBuild := plistString(readVolFileSoft(cos, "System/Library/CoreServices/SystemVersion.plist"), "ProductBuildVersion")
		if ssvBuild != "" && cosBuild != "" && ssvBuild != cosBuild {
			log.Fatalf("build mismatch: SSV=%q CryptexOS=%q (refusing to mix incompatible builds)", ssvBuild, cosBuild)
		}
		if ssvBuild != "" {
			log.Printf("fullroot build: SSV=%s CryptexOS=%s", ssvBuild, cosBuild)
		}
		if *hideSepShim {
			// Mirror fwprep's dropIntelSEPBootTaskProgram exactly: hide the path
			// only when it is a symlink to seputil (the arm64e-only SEP shim); a
			// genuine x86_64 init_data_protection is left in place. With no SEP,
			// launchd then logs "optional boot task not present" and skips it,
			// which is faithful Intel-Mac behaviour, not a stub.
			if ent, err := ssv.Lookup("usr/libexec/init_data_protection"); err == nil && ent.Type == uint16(types.DT_LNK) {
				if tgt, err := ssv.Readlink(ent.ID); err == nil && path.Base(tgt) == "seputil" {
					c.hide["/usr/libexec/init_data_protection"] = true
					log.Printf("intel: hiding SEP data-protection boot task shim (init_data_protection -> seputil)")
				}
			}
		}
		log.Printf("fullroot: %d firmlinks, %d overmounts", len(c.firmlinks), len(c.mounts))
		root = &cnode{c: c, logical: "/", vol: volSSV, id: uint64(types.ROOT_DIR_INO_NUM), typ: uint16(types.DT_DIR)}
		label = "fullroot"
	case *oidStr != "" && *cryptex == "":
		oid, err := parseOID(*oidStr)
		if err != nil {
			log.Fatalf("bad -oid %q: %v", *oidStr, err)
		}
		r, err := d.openVolume(oid)
		if err != nil {
			log.Fatalf("open volume 0x%x: %v", oid, err)
		}
		v := &volume{name: fmt.Sprintf("volume:0x%x", oid), r: r}
		root = &node{vol: v, id: uint64(types.ROOT_DIR_INO_NUM), typ: uint16(types.DT_DIR)}
		label = v.name
	case *cryptex != "" && *oidStr == "":
		r, err := openCryptex(d, poid, *cryptex, *uuidDir)
		if err != nil {
			log.Fatalf("open cryptex %s: %v", *cryptex, err)
		}
		v := &volume{name: "cryptex:" + *cryptex, r: r}
		root = &node{vol: v, id: uint64(types.ROOT_DIR_INO_NUM), typ: uint16(types.DT_DIR)}
		label = v.name
	default:
		log.Fatal("specify exactly one of -fullroot, -oid, or -cryptex")
	}

	if err := serve(root, label, *mnt, *debug, *defaultPerms); err != nil {
		log.Fatal(err)
	}
}
