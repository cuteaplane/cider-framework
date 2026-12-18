# `ports/dsmos` — open-source DSMOS (`DontStealMacOSX`)

GPL-3.0-or-later. Reimplements the page-transform behaviour of Intel macOS's
`DontStealMacOSX.kext` (`com.apple.Dont_Steal_Mac_OS_X`, version 7.0.0) so Cider
can run `SG_PROTECTED_VERSION_1` Mach-O images such as `loginwindow.app`.
No Apple binary, disassembly, kext or firmware material is included. SHA-256,
Blowfish-CBC and AES-256-CBC are provided by OpenSSL `libcrypto` (Apache-2.0,
GPL-3.0-compatible; Blowfish is in OpenSSL 3's `legacy` provider, which the
module loads at init).

The implementation is clean-room: the kext was reverse-engineered from its
on-disk BootKernelExtensions image and its open XNU caller interface
(`bsd/kern/mach_loader.c` `unprotect_dsmos_segment`, `dsmos_page_transform`),
then re-expressed against the published Blowfish / AES-256 / SHA-256
specifications. Only pages protected by `SG_PROTECTED_VERSION_1` are handled;
there is no FairPlay or App Store app decryption support.

## Reverse-engineering notes

### What the kext does

The kext is an `IOService` subclass that registers a pager page-transform hook
and has one notification handler (the AppleSMC service match). In that handler,
on macOS 15.8.3 (build 24H225):

1. It sends the AppleSMC method at vtable offset `0x850` with selector
   `0x4f534b30` (`"OSK0"`) and length `0x20` (32 bytes), and selector
   `0x4f534b31` (`"OSK1"`) and length `0x20` (32 bytes). The kext fails with
   `"DSMOS: SMC read error K0: %d"` / `K1` on error and logs
   `"DSMOS: SMC returned incorrect key"` if the check below fails.
2. It computes `SHA-256(OSK0 || OSK1)` and compares the 32-byte digest with the
   constant in `__DATA.__const`:

   ```
   5c0caad0974db5850bfcff8f1ce4839216cac63eea42e33f0b332bbf26f9c443
   ```

   The universal AppleSMC OSK0/OSK1 values match this digest:
   `OSK0 = "ourhardworkbythesewordsguardedpl"` (32 bytes),
   `OSK1 = "easedontsteal(c)AppleComputerInc"` (32 bytes).
3. It calls the kernel's `aes_decrypt_key` with the 32-byte OSK0 and OSK1 into
   two AES-256 decrypt contexts, and expands a 64-byte
   `Blowfish(key = OSK0 || OSK1)` key schedule (18 P dwords + 4 x 256 S
   dwords, initialised from the standard Blowfish hexadecimal expansion of pi
   in `__DATA.__const`).
4. It clears the 64-byte stack key buffers, sets the global `initialized` byte
   to 1 and registers the page transform.

The hook signature is `uint32_t hook(const void* from, void* to,
uint64_t src_offset, uint32_t crypt_ops)`. Before initialization it returns
`0xffffffff` and does not write. `src_offset` is not used. The branches are:

| `crypt_ops` | Behaviour |
| --- | --- |
| `0x2e69cf40` | **Blowfish-CBC** over all 4096 bytes of the page; IV = 0 at the start of the page. This is the value current XNU passes in `crypt_info.crypt_ops = (void*)0x2e69cf40` from `unprotect_dsmos_segment`. |
| `0xc2286295` | **Legacy AES-CBC**: first 2048 bytes decrypted with AES-256 keyed by OSK0, second 2048 bytes with AES-256 keyed by OSK1; each half is its own CBC stream with IV = 0. |
| `0` | Old-kernel path: logs `"DSMOS++: WARNING -- Old Kernel\n"` once (counter in BSS), then runs the AES branch above. |
| anything else | Plain `memcpy(to, from, 4096)`. |

Key observation: the kext zeroes its 16-byte IV buffer (Blowfish branch uses an
8-byte stack buffer, AES branch a static zero 16-byte BSS buffer) on *every*
hook call. So every 4 KiB page is an independent CBC stream with a zero IV;
the chaining does not cross pages. (Decrypting the whole protected region as
one long CBC stream gives the same result for all but the first 8 bytes of
each page, which is a useful way to tell the two apart; the kext and XNU
behave per page.)

### How XNU uses the hook

From XNU `bsd/kern/mach_loader.c`:

- `APPLE_UNPROTECTED_HEADER_SIZE = 3 * 4096` (`0x3000`), measured from the
  start of the selected Mach-O slice.
- For an `LC_SEGMENT_64` with `flags & SG_PROTECTED_VERSION_1` (`0x8`),
  `unprotect_dsmos_segment` leaves the first three slice pages plaintext and
  maps everything after them with `vm_map_apple_protected(...)`:
  `page_decrypt = dsmos_page_transform`, `crypt_ops = 0x2e69cf40`.
- The segment's `fileoff` is slice-relative, so a protected segment at
  `fileoff` 0 keeps slice bytes `[0, 0x3000)` plaintext and transforms pages
  from slice offset `0x3000` to `fileoff + filesize`.

### Observed loginwindow (macOS 15.8.3)

The x86_64 slice of
`/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow`
(inside a FAT `cafebabe` file, slice at file offset `0x4000`) has:

- `__TEXT`: `vmaddr 0x100000000`, `vmsize = filesize = 0x129000`, `fileoff 0`,
  `maxprot = initprot = 5`, segment flags `0x8` (`SG_PROTECTED_VERSION_1`);
  `__text` starts at slice offset `0x5aa0`, `__cstring` at `0x112fc1`.
- Protected region `[0x3000, 0x129000)` = 294 pages of 4096 bytes.
- Decrypting those pages with the Blowfish-CBC/zero-IV page transform yields
  valid x86_64: at `0x5aa0` the bytes are `55 48 89 e5 41 57 41 56 41 55 ...`
  and the strings section reads back normally. The page pad at slice `0x4000`
  decrypts to zeros. `cider-dsmos decrypt` on this file reports 294 pages and
  the result matches an independent Python implementation byte for byte.

### Blowfish details

The kext's Blowfish block helper reads both 32-bit halves little-endian from
memory, but its CBC wrapper byte-swaps the block words before/after calling it
and stores network byte order bytes, so the effective cipher is standard
Blowfish on big-endian 32-bit halves with the 64-byte key OSK0 || OSK1. The
key schedule matches Schneier's published Blowfish (all-zero key and block
give `4ef99745 6198dd78`). OpenSSL's `EVP_bf_cbc()` is compatible with a
64-byte key when `EVP_CIPHER_CTX_set_key_length(ctx, 64)` is used (Blowfish's
default EVP key length is 16).

## Files

| File | Role |
| --- | --- |
| `dsmos.h`, `dsmos.cpp` | `cider::dsmos` API: `Transform` (init with OSK0/OSK1 or the universal AppleSMC pair + SHA-256 digest check; `transform`/`transform_page` implementing the hook ops table), `verify_osk`, `sha256`, and OpenSSL-backed `blowfish_cbc_*` / `aes256_cbc_*` helpers. |
| `dsmos_tool.cpp` | `cider-dsmos` standalone tool: `verify` checks the AppleSMC OSK digest; `decrypt <in> <out>` selects the x86_64 slice, finds `SG_PROTECTED_VERSION_1` segments and decrypts their protected pages into `<out>` (294 pages for loginwindow). |
| `tests/dsmos_test.cpp` | SHA-256 / Blowfish / AES known-answer vectors, OSK digest check, and the kext ops table (Blowfish page, legacy AES page split 2 KiB + 2 KiB, ops 0 warning counter, unknown-ops copy, uninitialized refusal). |

## API sketch

```cpp
#include "dsmos/dsmos.h"

cider::dsmos::Transform t;
if (t.init_apple_smc() == cider::dsmos::Status::ok) {
  // from/to may alias; ops is XNU's crypt_ops value.
  t.transform(from, to, /*src_offset=*/file_off, cider::dsmos::kOpsBlowfish);
}
```

`Transform::init(key64, verify_digest)` accepts an explicit OSK0 || OSK1 key
(64 bytes) when a different SMC key store is in use; `init_apple_smc()` uses
the universal pair and enforces the SHA-256 digest.

## Loader integration

`ports/api/image.h` adds `kSegmentFlagProtected`; the Mach-O parsers set it
for `LC_SEGMENT_64` commands with segment flag `0x8`.
`ports/upstream/loader/loader_image.cpp` maps with a temporary writable
protection, calls `decrypt_protected_segment()` (Blowfish-CBC, per-page zero
IV, skipping the first three slice pages) before restoring the final
`mprotect`, and then zeroes any file-tail bytes beyond `filesize`.

Key selection in the loader: by default `init_apple_smc()` with the SHA-256
digest check; `CIDER_DSMOS_OSK` in the environment overrides it with 64 ASCII
bytes or 128 hex characters (for fixtures or a different SMC key store).

## Build and test

```sh
# Standalone module
cmake -S ports/dsmos -B /tmp/cider-dsmos-build -G Ninja
cmake --build /tmp/cider-dsmos-build
ctest --test-dir /tmp/cider-dsmos-build --output-on-failure

# Tool on an extracted loginwindow (input is left untouched)
/tmp/cider-dsmos-build/cider-dsmos verify
/tmp/cider-dsmos-build/cider-dsmos decrypt /path/to/loginwindow /tmp/loginwindow.dec
```

The loader's K5 test builds a synthetic `SG_PROTECTED_VERSION_1` executable
(plaintext `[0, 0x3000)`, independently encrypted pages after it) and checks
that `map_executable()` returns a fully decrypted mapping.
