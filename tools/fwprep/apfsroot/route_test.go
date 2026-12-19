package main

import "testing"

const testFirmlinks = "/AppleInternal\tAppleInternal\n" +
	"/Applications\tApplications\n" +
	"/Library\tLibrary\n" +
	"/System/Library/Caches\tSystem/Library/Caches\n" +
	"/System/Library/Assets\tSystem/Library/Assets\n" +
	"/Users\tUsers\n" +
	"/private\tprivate\n" +
	"/usr/local\tusr/local\n"

func newTestComposite() *composite {
	return newComposite(nil, nil, nil, nil, testFirmlinks)
}

func TestParseFirmlinks(t *testing.T) {
	fl := parseFirmlinks(testFirmlinks)
	if len(fl) != 8 {
		t.Fatalf("want 8 firmlinks, got %d", len(fl))
	}
	if fl[0].logical != "/AppleInternal" || fl[0].dataSub != "AppleInternal" {
		t.Fatalf("bad first firmlink: %+v", fl[0])
	}
}

func TestRoute(t *testing.T) {
	c := newTestComposite()
	cases := []struct {
		logical string
		wantVol volIdx
		wantSub string
		wantSym bool
		wantTgt string
	}{
		{"/", volSSV, "", false, ""},
		{"/usr/bin", volSSV, "usr/bin", false, ""},
		{"/Users", volData, "Users", false, ""},
		{"/Users/alice/doc", volData, "Users/alice/doc", false, ""},
		{"/private/etc", volData, "private/etc", false, ""},
		{"/Applications/Safari.app", volData, "Applications/Safari.app", false, ""},
		{"/usr/local/bin/x", volData, "usr/local/bin/x", false, ""},
		{"/System/Library/Caches/x", volData, "System/Library/Caches/x", false, ""},
		{"/System/Cryptexes/OS", volCryptOS, "", false, ""},
		{"/System/Cryptexes/OS/System/Library/dyld", volCryptOS, "System/Library/dyld", false, ""},
		{"/System/Cryptexes/App/System/Library/x", volCryptApp, "System/Library/x", false, ""},
		{"/System/Cryptexes", volSSV, "System/Cryptexes", false, ""},
		{"/System/Library/Frameworks", volSSV, "System/Library/Frameworks", false, ""},
	}
	for _, tc := range cases {
		vol, sub, sym, tgt := c.route(tc.logical)
		if vol != tc.wantVol || sub != tc.wantSub || sym != tc.wantSym || tgt != tc.wantTgt {
			t.Errorf("route(%q) = (%v,%q,sym=%v,%q), want (%v,%q,%v,%q)",
				tc.logical, vol, sub, sym, tgt, tc.wantVol, tc.wantSub, tc.wantSym, tc.wantTgt)
		}
	}
}

func TestRouteSynthesizedSymlink(t *testing.T) {
	c := newTestComposite()
	vol, sub, sym, tgt := c.route("/System/Library/dyld")
	if !sym {
		t.Fatalf("/System/Library/dyld should be a synthesized symlink")
	}
	if tgt != "../../System/Cryptexes/OS/System/Library/dyld" {
		t.Fatalf("bad dyld target: %q", tgt)
	}
	_ = vol
	_ = sub
}

func TestSplitJoinLogical(t *testing.T) {
	cases := []struct{ in, parent, name string }{
		{"/System/Cryptexes/OS", "/System/Cryptexes", "OS"},
		{"/Users", "/", "Users"},
		{"/", "/", ""},
	}
	for _, tc := range cases {
		p, n := splitLogical(tc.in)
		if p != tc.parent || n != tc.name {
			t.Errorf("splitLogical(%q) = (%q,%q), want (%q,%q)", tc.in, p, n, tc.parent, tc.name)
		}
	}
	if joinLogical("/", "Users") != "/Users" {
		t.Errorf("joinLogical root wrong")
	}
	if joinLogical("/System", "Library") != "/System/Library" {
		t.Errorf("joinLogical nested wrong")
	}
}

func TestInoPacking(t *testing.T) {
	c := newTestComposite()
	if got := c.ino(volSSV, 2); got>>56 != uint64(volSSV) {
		t.Errorf("ino top byte should encode volume: %x", got)
	}
	if c.ino(volSSV, 2) == c.ino(volData, 2) {
		t.Errorf("same inode id in different volumes must not collide")
	}
	if c.ino(volData, 42) != c.ino(volData, 42) {
		t.Errorf("ino must be deterministic")
	}
	// synthesized symlink inodes live in their own high namespace
	if c.symIno("/System/Library/dyld")>>56 != 0xFF {
		t.Errorf("symIno should use 0xFF top byte")
	}
	if c.symIno("/System/Library/dyld") == c.symIno("/System/Library/other") {
		t.Errorf("distinct symlinks need distinct inodes")
	}
}

func TestPlistString(t *testing.T) {
	txt := "<plist><dict>\n\t<key>ProductBuildVersion</key>\n\t<string>24H241</string>\n\t<key>ProductName</key>\n\t<string>macOS</string>\n</dict></plist>"
	if got := plistString(txt, "ProductBuildVersion"); got != "24H241" {
		t.Errorf("ProductBuildVersion = %q, want 24H241", got)
	}
	if got := plistString(txt, "ProductName"); got != "macOS" {
		t.Errorf("ProductName = %q, want macOS", got)
	}
	if got := plistString(txt, "Missing"); got != "" {
		t.Errorf("Missing key = %q, want empty", got)
	}
}

func TestNewCompositeInitializesDirCache(t *testing.T) {
	c := newComposite(nil, nil, nil, nil, testFirmlinks)
	if c.dirs == nil {
		t.Fatal("dir cache must be initialized")
	}
}
