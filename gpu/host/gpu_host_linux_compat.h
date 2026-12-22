// SPDX-License-Identifier: GPL-3.0-or-later
//
// Linux 桌面宿主编译兼容层：仓库锁定的 reims-vgpu 头文件尚未包含上游后续的
// “present waits for its writers” 线扩展（RgfxPresentSurfaceWait /
// RGFX_PRESENT_SURFACE_WAIT_OFFSET）。当 reims 头文件已定义它们时本文件不再重复声明；
// 否则提供与线协议 ABI 等宽的定义，供 gpu-host.cpp 编译。旧版 libreims_vgpu 会忽略
// PRESENT_SURFACE 末尾多出的等待字段。
#pragma once

#include <stdint.h>

#ifndef RGFX_PRESENT_WAIT_NO_GEN
#define RGFX_PRESENT_WAIT_NO_GEN (1u << 0)
#endif

#ifndef RGFX_PRESENT_SURFACE_WAIT_OFFSET
#define RGFX_PRESENT_SURFACE_WAIT_OFFSET 40
typedef struct RgfxPresentSurfaceWait {
  uint64_t event_obj_id;
  uint64_t value;
  uint32_t timeout_ms;
  uint32_t flags;
} RgfxPresentSurfaceWait;
static_assert(sizeof(RgfxPresentSurfaceWait) == 24, "RgfxPresentSurfaceWait is 24 bytes on the wire");
#endif
