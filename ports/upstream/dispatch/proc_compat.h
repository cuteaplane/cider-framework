// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// The locked upstream proc.h uses GNU __int128 in MemoryPressure::sample
// for an overflow-free percentage. Keep that header unchanged and retain
// -Wpedantic/-Werror throughout our adapter code; GCC needs a scoped exception
// only while parsing this upstream header.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif
#include "proc.h"
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
