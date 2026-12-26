// SPDX-License-Identifier: GPL-3.0-or-later
//
// Translated-mode IOHIDEventService pre-dispatch (kernel glue).
//
// kernel/iokit.cpp keeps the native HID service implementation, but translated
// guest execution cannot hand kernel-mapped host pointers into guest VA space:
// its 2863 queue-map and non-metadata 2865 methods are guarded off.  This module
// serves those requests for IOHIDEventService connections through the existing
// display MIG pre-dispatch point:
//   * 2862 open: delegates connection creation to iokit::serve, then installs
//     the hostlink input sink for the translated HID queues;
//   * 2863: maps a host-owned shared queue into the guest via the scoped
//     GuestHostSharedMappingProvider (never returns a host pointer);
//   * 2818/2867: records the guest notification port;
//   * 2865/2866: user-client open/close and honest Unsupported for methods the
//     built-in services do not answer in translated mode.
// All file access is limited to this module (hid_event_queue.h) and its test.
#pragma once

#include <cstdint>

namespace idroid::mig {
enum class Kobj : std::uint8_t;
struct Request;
struct ReplySpec;
}  // namespace idroid::mig

namespace cider::devices::display::hid_event_service {

// Returns true when the request was handled here and `out` holds the reply.
// Returns false for non-translated execution, non-IOHIDEventService targets and
// request ids this module does not own, so the caller continues through the
// existing adapter/iokit path unchanged.
bool serve(idroid::mig::Kobj kind, const idroid::mig::Request& rq,
           idroid::mig::ReplySpec& out);

// Restores the native IOHIDSystem user-client method ABI for a translated
// connection the adapter classifies as neither IOHIDEventService nor a display
// connection: the synchronous 2865 open (0) / close (1) WindowServer issues to
// IOHIDParamUserClient are answered with zeroed outputs exactly as
// kernel/iokit.cpp's accepting("IOHIDSystem") does natively, and the 2863
// IOHIDCreateSharedMemory gets the native EvGlobals shared page (64 KiB,
// host-owned anonymous backing shared into the current Guest — never a host
// pointer), as kernel/iokit.cpp's case 2863 answers natively; the translated
// guard in iokit::serve rejects both before their native branches ever run.
// Everything else returns false so the caller keeps its existing path. Read-only
// registry queries only; never claims a port right beyond the caller's request.
bool restore_native_hid_system_io(const idroid::mig::Request& rq,
                                  idroid::mig::ReplySpec& out);

// Drops host queue ownership and per-process HID state.  Guest mappings remain
// the guest ledger's to release; this module never claims their release.
void shutdown();

}  // namespace cider::devices::display::hid_event_service
