// SPDX-License-Identifier: GPL-3.0-or-later
//
// Linux 桌面宿主编译兼容层：当前 work/src/reims-vgpu 工作树尚未合并上游后续的
// “present waits for its writers” 补丁。gpu-host.cpp 在 display 路径中引用了该补丁新增的
// RgfxPresentSurfaceWait / RGFX_PRESENT_SURFACE_WAIT_OFFSET；桌面 Linux 运行时并不使用
// --display 这条 Android 展示链路，因此这里只提供与线协议 ABI 等宽的编译桩，保持
// 旧版 libreims_vgpu 线格式（signal == nullptr 时不会发送该结构）。
#pragma once

#include <stdint.h>

#ifndef RGFX_PRESENT_SURFACE_WAIT_OFFSET
#define RGFX_PRESENT_SURFACE_WAIT_OFFSET 40
#endif

#ifndef RGFX_PRESENT_WAIT_NO_GEN
#define RGFX_PRESENT_WAIT_NO_GEN (1u << 0)
#endif

#ifndef RGFX_PRESENT_SURFACE_WAIT_DEFINED
#define RGFX_PRESENT_SURFACE_WAIT_DEFINED
typedef struct RgfxPresentSurfaceWait {
  uint64_t event_obj_id;
  uint64_t value;
  uint32_t timeout_ms;
  uint32_t flags;
} RgfxPresentSurfaceWait;
static_assert(sizeof(RgfxPresentSurfaceWait) == 24, "RgfxPresentSurfaceWait is 24 bytes on the wire");
#endif
