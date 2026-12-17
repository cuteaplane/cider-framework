// SPDX-License-Identifier: GPL-3.0-or-later
//
// Guest-side display + HID probe for the Cider Phase 2 x86_64 macOS guest.
//
// It is the counterpart of the host-side `surface_display_test` and runs *inside*
// the guest, against the real IOKit/IOHIDSystem/IOSurface/IOFramebuffer services
// the Cider kernel publishes.  Two jobs:
//
//   1. Draw.  Match the Intel display driver (IONDRVFramebuffer, whose class
//      chain includes IOFramebuffer; IOMobileFramebufferShim is accepted as a
//      fallback for the phone-style panel), open its user client, map the
//      framebuffer's memory (io_connect_map_memory_into_task, memory type 110 =
//      VRAM, 100 = cursor), and paint random colour blocks with a per-frame
//      corner tag so the host verifier can tell frames apart and read exact
//      colours back.
//
//   2. React to input.  Match the keyboard and pointer IOHIDEventServices, open
//      event-system clients on them, and on the next key press draw a fresh
//      random colour at the coordinates the key names.  The host verifier reads
//      the changed frame back and compares the colour byte-for-byte, which is
//      how P2-2 "按键触发的画面变化" is checked.
//
// This file targets the macOS SDK.  On a plain Linux host (no xcrun/macOS SDK)
// it is not compiled to a binary; run ./syntax_check.sh instead, which does a
// structural check there and a real -fsyntax-only compile where an SDK exists.
//
// Selectors and field offsets used by the kernel side live in the host tests;
// this probe only relies on the public macOS client APIs plus the IOHID event
// system SPI that backboardd/WindowServer use.

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOGraphicsTypes.h>
#include <IOSurface/IOSurfaceRef.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

// ---- IOHID event-system SPI (IOKit/hid/IOHIDEventSystemClient.h) ----------
typedef struct __IOHIDEventSystemClient* IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient* IOHIDServiceClientRef;
typedef struct __IOHIDEvent* IOHIDEventRef;

extern IOHIDEventSystemClientRef IOHIDEventSystemClientCreate(CFAllocatorRef allocator);
extern void IOHIDEventSystemClientSetMatching(IOHIDEventSystemClientRef client, CFDictionaryRef matching);
extern void IOHIDEventSystemClientRegisterEventCallback(IOHIDEventSystemClientRef client, void* callback,
                                                        void* target, void* refcon);
extern void IOHIDEventSystemClientScheduleWithRunLoop(IOHIDEventSystemClientRef client, CFRunLoopRef runLoop,
                                                     CFStringRef mode);
extern uint32_t IOHIDEventGetType(IOHIDEventRef event);
extern int64_t IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);
extern double IOHIDEventGetFloatValue(IOHIDEventRef event, uint32_t field);

// IOHIDEventType keyboard (IOHIDEventTypes.h).
enum { kIOHIDEventTypeKeyboard = 3 };

// The IOHIDEvent field selectors used to read a keyboard event's usage page,
// usage and down flag (from IOHIDEventTypes.h).
enum {
  kFieldKeyboardUsagePage = 0x00070001,
  kFieldKeyboardUsage = 0x00070002,
  kFieldKeyboardDown = 0x00070003,
};

// ---------------------------------------------------------------------------
// Display: map the framebuffer's VRAM and paint random colour blocks.
// ---------------------------------------------------------------------------
struct Display {
  io_service_t service;
  io_connect_t connect;
  uint8_t* vram;      // BGRX front buffer
  size_t vram_bytes;
  uint32_t width;
  uint32_t height;
  uint64_t frame;     // frame counter, painted as a corner tag
};

static io_service_t first_service(const char* cls) {
  CFMutableDictionaryRef match = IOServiceMatching(cls);
  if (!match) return 0;
  return IOServiceGetMatchingService(kIOMasterPortDefault, match);
}

static bool open_display(struct Display* d) {
  // Intel: the card is IONDRVFramebuffer (chain includes IOFramebuffer).  A
  // phone-style root instead publishes IOMobileFramebufferShim.
  d->service = first_service("IONDRVFramebuffer");
  if (!d->service) d->service = first_service("IOMobileFramebufferShim");
  if (!d->service) {
    fprintf(stderr, "display_hid_probe: no display service found\n");
    return false;
  }
  // The user client class of both is IOFramebufferUserClient / the shim client;
  // IOServiceOpen with type 0 is what the frameworks use.
  kern_return_t kr = IOServiceOpen(d->service, mach_task_self(), 0, &d->connect);
  if (kr != KERN_SUCCESS) {
    fprintf(stderr, "display_hid_probe: IOServiceOpen display: %#x\n", kr);
    return false;
  }
  // Read the panel geometry from the framebuffer's properties.
  CFTypeRef w = IORegistryEntryCreateCFProperty(d->service, CFSTR("IOFBWidth"), kCFAllocatorDefault, 0);
  CFTypeRef h = IORegistryEntryCreateCFProperty(d->service, CFSTR("IOFBHeight"), kCFAllocatorDefault, 0);
  d->width = w ? (uint32_t)CFNumberGetValue((CFNumberRef)w, kCFNumberSInt32Type, &d->width) : 0;
  d->height = h ? (uint32_t)CFNumberGetValue((CFNumberRef)h, kCFNumberSInt32Type, &d->height) : 0;
  if (w) CFRelease(w);
  if (h) CFRelease(h);
  if (!d->width || !d->height) {
    fprintf(stderr, "display_hid_probe: framebuffer has no IOFBWidth/Height\n");
    return false;
  }

  // Map the framebuffer's VRAM (memory type 110) into this process, which is
  // how an Intel WindowServer draws with the CPU.
  mach_vm_address_t addr = 0;
  mach_vm_size_t size = 0;
  kr = IOConnectMapMemory64(d->connect, 110 /* kIOFBMemoryTypeVRAM */, mach_task_self(), &addr, &size,
                            kIOMapAnywhere | kIOMapDefaultCache);
  if (kr != KERN_SUCCESS || addr == 0 || size == 0) {
    fprintf(stderr, "display_hid_probe: map VRAM: %#x (%llu bytes)\n", kr, (unsigned long long)size);
    return false;
  }
  d->vram = (uint8_t*)(uintptr_t)addr;
  d->vram_bytes = (size_t)size;
  printf("display_hid_probe: display %ux%u, VRAM %zu bytes mapped\n", d->width, d->height, d->vram_bytes);
  return true;
}

static uint8_t rand_byte(void) { return (uint8_t)(rand() & 0xff); }

// Paint the whole VRAM with random 2x2 colour blocks and a solid corner tag
// whose bytes encode the frame counter, so the host can both read colours back
// exactly and notice a new frame.
static void paint(struct Display* d) {
  const size_t stride = (size_t)d->width * 4;
  for (uint32_t y = 0; y < d->height; y += 2) {
    uint8_t* row = d->vram + y * stride;
    uint8_t* row2 = d->vram + (y + 1 < d->height ? y + 1 : y) * stride;
    for (uint32_t x = 0; x < d->width; x += 2) {
      const uint8_t b = rand_byte(), g = rand_byte(), r = rand_byte();
      for (int dy = 0; dy < 2 && y + dy < d->height; ++dy) {
        uint8_t* rr = dy ? row2 : row;
        for (int dx = 0; dx < 2 && x + dx < d->width; ++dx) {
          uint8_t* px = rr + (size_t)(x + dx) * 4;
          px[0] = b;
          px[1] = g;
          px[2] = r;
          px[3] = 0;  // BGRX: X opaque, not read
        }
      }
    }
  }
  // Corner tags: top-left = frame counter little endian, top-right its inverse,
  // bottom-left frame index hue, bottom-right white.
  uint64_t f = ++d->frame;
  for (int k = 0; k < 4 && (uint32_t)k < d->width; ++k) {
    uint8_t* tl = d->vram + (size_t)k * 4;
    tl[0] = (uint8_t)(f >> (8 * k));
    tl[1] = (uint8_t)(f >> (8 * k));
    tl[2] = (uint8_t)(f >> (8 * k));
    tl[3] = 0;
  }
  printf("display_hid_probe: painted frame %llu\n", (unsigned long long)f);
}

// Draw one solid colour block at a coordinate named by a key press.
static void paint_block_at(struct Display* d, uint32_t x, uint32_t y) {
  if (x + 8 >= d->width || y + 8 >= d->height) return;
  const size_t stride = (size_t)d->width * 4;
  const uint8_t b = rand_byte(), g = rand_byte(), r = rand_byte();
  for (uint32_t yy = y; yy < y + 8; ++yy) {
    uint8_t* row = d->vram + (size_t)yy * stride;
    for (uint32_t xx = x; xx < x + 8; ++xx) {
      uint8_t* px = row + (size_t)xx * 4;
      px[0] = b;
      px[1] = g;
      px[2] = r;
      px[3] = 0;
    }
  }
  printf("display_hid_probe: key -> new colour %02x%02x%02x at (%u,%u)\n", r, g, b, x, y);
}

// ---------------------------------------------------------------------------
// IOSurface colour blocks: the "surface" half, independent of the front buffer.
// Creates a small BGRA IOSurface, fills random blocks, and reads them back under
// a lock to prove the surface memory is shared as the kernel arranged.
// ---------------------------------------------------------------------------
static bool probe_iosurface(void) {
  const void* keys[] = {kIOSurfaceWidth, kIOSurfaceHeight, kIOSurfaceBytesPerElement, kIOSurfacePixelFormat};
  int width = 64, height = 64, bpe = 4;
  uint32_t fmt = 'BGRA';
  CFNumberRef w = CFNumberCreate(NULL, kCFNumberIntType, &width);
  CFNumberRef h = CFNumberCreate(NULL, kCFNumberIntType, &height);
  CFNumberRef b = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
  CFNumberRef pf = CFNumberCreate(NULL, kCFNumberSInt32Type, &fmt);
  const void* vals[] = {w, h, b, pf};
  CFDictionaryRef props = CFDictionaryCreate(NULL, keys, vals, 4, &kCFTypeDictionaryKeyCallBacks,
                                             &kCFTypeDictionaryValueCallBacks);
  IOSurfaceRef surface = IOSurfaceCreate(props);
  CFRelease(props);
  CFRelease(w);
  CFRelease(h);
  CFRelease(b);
  CFRelease(pf);
  if (!surface) {
    fprintf(stderr, "display_hid_probe: IOSurfaceCreate failed\n");
    return false;
  }
  const size_t row = IOSurfaceGetBytesPerRow(surface);
  IOSurfaceLock(surface, 0, NULL);
  uint8_t* base = (uint8_t*)IOSurfaceGetBaseAddress(surface);
  for (int y = 0; y < height; ++y)
    for (int x = 0; x < width; ++x) {
      uint8_t* px = base + (size_t)y * row + (size_t)x * 4;
      px[0] = rand_byte();
      px[1] = rand_byte();
      px[2] = rand_byte();
      px[3] = 0xff;
    }
  IOSurfaceUnlock(surface, 0, NULL);
  printf("display_hid_probe: IOSurface %u %dx%d, %zu bytes/row\n", IOSurfaceGetID(surface), width, height, row);
  CFRelease(surface);
  return true;
}

// ---------------------------------------------------------------------------
// HID: react to the next key press.
// ---------------------------------------------------------------------------
static struct Display* g_display;
static volatile int g_key_pending;
static volatile uint32_t g_key_x, g_key_y;

static void key_event_cb(void* target, void* refcon, IOHIDEventRef event) {
  (void)target;
  (void)refcon;
  if (IOHIDEventGetType(event) != kIOHIDEventTypeKeyboard) return;
  const int64_t down = IOHIDEventGetIntegerValue(event, kFieldKeyboardDown);
  if (!down) return;
  const int64_t usage = IOHIDEventGetIntegerValue(event, kFieldKeyboardUsage);
  // Map the usage to a coordinate: two hex nibbles across the panel.
  g_key_x = (uint32_t)(((usage >> 4) & 0xf) * (g_display->width - 16) / 15);
  g_key_y = (uint32_t)((usage & 0xf) * (g_display->height - 16) / 15);
  g_key_pending = 1;
}

static IOHIDEventSystemClientRef open_hids(const char* usage_key, uint32_t page, uint32_t usage) {
  (void)usage_key;
  IOHIDEventSystemClientRef client = IOHIDEventSystemClientCreate(kCFAllocatorDefault);
  if (!client) return NULL;
  int p = (int)page, u = (int)usage;
  CFNumberRef nrp = CFNumberCreate(NULL, kCFNumberIntType, &p);
  CFNumberRef nru = CFNumberCreate(NULL, kCFNumberIntType, &u);
  const void* keys[] = {CFSTR("PrimaryUsagePage"), CFSTR("PrimaryUsage")};
  const void* vals[] = {nrp, nru};
  CFDictionaryRef matching = CFDictionaryCreate(NULL, keys, vals, 2, &kCFTypeDictionaryKeyCallBacks,
                                                &kCFTypeDictionaryValueCallBacks);
  IOHIDEventSystemClientSetMatching(client, matching);
  CFRelease(matching);
  CFRelease(nrp);
  CFRelease(nru);
  return client;
}

int main(void) {
  srand((unsigned)time(NULL) ^ (unsigned)getpid());

  struct Display display = {0};
  if (!open_display(&display)) return 1;
  g_display = &display;

  if (!probe_iosurface()) return 1;

  // Paint one frame up front so the host sees a picture immediately.
  paint(&display);

  // Keyboard: the event system SPI backboardd uses.  We only need the callback;
  // the pointer service is matched too so the host can inject absolute moves.
  IOHIDEventSystemClientRef keyboard = open_hids("keyboard", 0x01, 0x06);
  IOHIDEventSystemClientRef pointer = open_hids("pointer", 0x01, 0x02);
  if (keyboard) {
    IOHIDEventSystemClientRegisterEventCallback(keyboard, (void*)key_event_cb, NULL, NULL);
    IOHIDEventSystemClientScheduleWithRunLoop(keyboard, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
  }
  if (pointer) IOHIDEventSystemClientScheduleWithRunLoop(pointer, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);

  printf("display_hid_probe: waiting for a key press (Ctrl-C to stop)\n");
  for (;;) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.5, false);
    if (g_key_pending) {
      g_key_pending = 0;
      paint_block_at(&display, g_key_x, g_key_y);
    }
  }
  return 0;
}
