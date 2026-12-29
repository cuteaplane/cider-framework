# UnRosetta2 NativeBridge

This optional Linux x86-64 path accelerates four forward copy and fill loops
in the ARM64e 26B131 platform library. Guest code and the original basic
blocks stay intact. It does not implement callbacks or translate a whole
function into a host call.

## Build and select a path

Configure the existing Dynarmic build with these options. Use a separate
build tree for comparisons with an unpatched Dynarmic.

```sh
cmake -S ports -B build/native-loops -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCIDER_BUILD_UNROSETTA2=ON -DCIDER_UNROSETTA2_BACKEND=dynarmic \
  -DCIDER_UNROSETTA2_NATIVE_BRIDGE=ON -DCIDER_BUILD_TESTS=ON
cmake --build build/native-loops
```

The build option defaults to OFF. When built in, the host environment
selects the path at engine creation, including each exec.

| Variable | Effect |
| --- | --- |
| `CIDER_NATIVE_LOOPS=off` or unset | No runtime hooks |
| `CIDER_NATIVE_LOOPS=libc` | Checked host memmove / memset |
| `CIDER_NATIVE_SHARED_MOVES=1` | Also replay aligned host-shared forward moves in libc mode |
| `CIDER_NATIVE_LOOPS=intel` | A1 calls to the verified Intel 24H241 SSE leaves |
| `CIDER_NATIVE_INTEL_DSC` | Main x86_64 cache path, with its sibling .01 file |
| `CIDER_NATIVE_LOOP_STATS=1` | Collect CPU time and cumulative counters for active engines |

Unknown modes, absent or unsupported caches and a mismatched ARM page
disable acceleration. The Intel path also needs a supported CPU, host page
size and verified dependency pages. All firmware is external and read-only.
The desktop launcher inherits the host variables. It needs no new flags.

## Execution boundary

* The loader supplies the mapped cache range to the engine. The registry
  checks its UUID and hashes the platform page once. Each hit rechecks
  RX permissions, mapping lifetime and the current loop instructions.
* The staged Dynarmic patch emits a guarded exit only at those four PCs.
  The patch is applied to a private build copy. A guard contains an
  engine-local pointer, so its block is excluded from persistence. The
  private JIT is destroyed before the counters. No shared translation or
  single-step mode uses these guards.
* A UserDefined4 exit returns to the same quantum. The host charges only
  completed, taken iterations and reloads the resulting CPU state. Any
  residual budget and the final iteration go to Dynarmic. A decline records
  X2 so the original block and decreasing back edges can execute without
  requesting the same batch again. Each new quantum clears that hint.
* Calls into libc and Intel require checked, non-overlapping private data.
  The original move range includes the live vector pair, preload and tail.
  Executable and split data mappings fall back. A decline has no write
  effects. An invalid Intel return is a fault and must never be replayed.
* Shared moves are disabled by default. When enabled, both spans must be
  external shared mappings with valid identities, the required permissions
  and 16-byte aligned loop addresses. Known overlaps still fall back.
  Two independent views can alias even when their object IDs differ. A
  dedicated SSE2 loop stores the live Q0 and Q1, then loads the next pair
  in ARM order. It keeps the final preload for the next quantum. Shared
  bytes never pass through either library. Shared fills stay on ARM.
  The `shared_moves` and `shared_bytes` counters are subsets of the totals.
* Fork inherits a private copy of the engine. Exec binds a fresh registry.
  A replaced code page invalidates the old match even at the same address.
  An unsupported image continues under the normal ARM engine.

The move guard compares residual X2 with 3072 for libc and 6144 for
Intel. Fill uses 7680 and 12288 respectively. A batch must still cover
the corresponding minimum after the budget clamp. These thresholds
exclude the original prologue. Smaller loops still pay an entry check.

## Verification

```sh
export CIDER_NATIVE_ARM_DSC_01=/path/to/dyld_shared_cache_arm64e.01
export CIDER_NATIVE_INTEL_DSC=/path/to/dyld_shared_cache_x86_64
ctest --test-dir build/native-loops --output-on-failure -L native
build/native-loops/unrosetta2/native_bridge/unrosetta2_native_engine --bench
```

The ARM .01 input is for tests only. Missing firmware skips the dependent
cases. The engine benchmark rotates off, libc and Intel, uses 32 original
ARM function calls per SVC and reports thread CPU nanoseconds per call.
The older loop benchmark measures work with the engine already stopped.

The optional desktop probe requires the external macOS 27 root, GPU bundle,
Wayland and the normal launcher prerequisites. It waits on the common boot
lock and uses a fresh tmpfs overlay for each mode. It leaves logs and the
overlay in the printed directory. It does not submit credentials.

```sh
python3 tests/ports/UnRosetta2/native_desktop.py \
  --cider build/native-loops/upstream/cider --gpu build/gpu-linux/bin/gpu-host \
  --stats --memory-at 90 --seconds 110 intel libc
python3 tests/ports/UnRosetta2/native_desktop.py \
  --cider build/native-loops/upstream/cider --gpu build/gpu-linux/bin/gpu-host \
  --memory-at 78 --seconds 85 off libc intel intel libc off
```

Use stats runs for attribution and separate runs without stats for timing.
Stats are sampled on power-of-two request counts, every 16384 JIT calls
and on normal engine destruction. `hosts.json` keeps the latest record per
PID in the launcher's PID namespace. These totals are lower bounds across
execs and abrupt exits. `jit_ns` covers Dynarmic Run including compilation
and callbacks. `bridge_ns` covers registry checks and dispatch including
declines. Both include timing overhead and exclude context save and reload.
The m0–m3 and f0–f3 counters group move and fill requests by residual X2
with boundaries at 8, 16 and 64 KiB. They count guarded requests, so short
calls are absent and a long call may span multiple quanta.

Service milestones record the first observed successful setexec at 50 ms
polling intervals. The first shown GPU present does not identify the login
screen. `cpu.json` tracks cumulative user and system CPU of sampled Cider
descendants every two seconds. Short-lived tasks can be missed. Waited
child CPU times can omit processes that outlive their parent.
`--memory-at` samples Cider PSS and private dirty pages once. Stats runs
also break out named dyld cache mappings in smaps. Anonymous copies are
included only in the process totals. GPU host memory is excluded.
Timeout 124 is expected at the configured limit. Check the milestones, GPU
log and guest errors before interpreting any result.

## First desktop comparison

The initial 26B131 measurements used the same Clang 21 Release runner
based on `a7d53c33` plus this change, full launchd, direct GPU, 1440×900
and a fresh overlay on each run. Six completed boots ran in the order
shown above. One interrupted Intel attempt was discarded and repeated.
Every completed boot recorded 104 successful setexec events. The table
reports two-run means except for the individual login screen observations.

| Mode | WindowServer (s) | loginwindow (s) | SecurityAgent (s) | First GPU present (s) | First sampled login UI (s) | CPU by 76 s (s) | PSS at 78 s (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| off | 15.87 | 16.07 | 39.26 | 41.11 | 59, 59 | 335.61 | 12320 |
| libc | 16.23 | 16.38 | 40.84 | 43.11 | 59, 61 | 343.52 | 12325 |
| intel | 15.77 | 15.97 | 39.47 | 41.53 | 59, 59 | 337.82 | 12327 |

An external observer sampled only the test window every two seconds
around the transition. The preceding image in each case was black. The
runner does not capture images. The six runs give no evidence of a
startup CPU, latency or memory saving. No post-login throughput or input
latency conclusion follows from these observations.

Separate 110 s diagnostics with stats recorded at least 19807 libc and
15629 Intel replacements across 151 reporting processes per run. Mapping
checks declined 6098 and 5709 requests respectively. Neither recorded a
backend failure. Samples for storagekitd alone accounted for over 30 CPU
seconds in Dynarmic in each run with fewer than 60 successful batches.

The integrated microbenchmark on the same host gave 1667, 323 and 700 ns
per 16 KiB writable-source copy for off, libc and Intel. At 1 KiB the
figures were 129, 151 and 143 ns. These are medians of three runs pinned
to one performance core. Keep acceleration opt-in.
