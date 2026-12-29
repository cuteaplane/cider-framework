# UnRosetta2 NativeBridge

This optional Linux x86-64 path accelerates four forward copy and fill loops
in the ARM64e 26B131 platform library. A separate opt-in covers long
comparisons in the same library. Guest code and the original basic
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
| `CIDER_NATIVE_COMPARE=1` | Also enable checked SSE2 comparison in either active loop mode |
| `CIDER_NATIVE_INTEL_DSC` | Main x86_64 cache path, with its sibling .01 file |
| `CIDER_NATIVE_LOOP_STATS=identity` | Emit host PID, guest PID and selected path at engine creation, including off and fallback |
| `CIDER_NATIVE_LOOP_STATS=1` | Collect CPU time and cumulative counters for active engines |

Unknown modes, absent or unsupported caches and a mismatched ARM page
disable acceleration. The Intel path also needs a supported CPU, host page
size and verified dependency pages. All firmware is external and read-only.
The desktop launcher inherits the host variables. It needs no new flags.

## Execution boundary

* The loader supplies the mapped cache range to the engine. The registry
  checks its UUID and hashes the platform page once. Each hit rechecks
  RX permissions, mapping lifetime and the current loop instructions.
* The staged Dynarmic patch guards four bulk entries and optionally one
  comparison edge. The patch is applied to a private build copy. Guarded
  blocks are excluded from persistence. Bulk guards contain engine-local
  pointers, so the private JIT is destroyed before the counters. No shared
  translation or single-step mode uses these guards.
* A UserDefined4 exit returns to the same quantum. For bulk operations the host charges only
  completed, taken iterations and reloads the resulting CPU state. Any
  residual budget and the final iteration go to Dynarmic. A decline records
  X2 for one resumption. A direct link back to the same block descriptor
  enters the original body after its guard. It still charges each iteration
  and takes the ordinary budget exit. Calls from other blocks, indirect
  targets and subsequent quanta recheck the guard.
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
For repeated measurements, pass `--reports-only` to keep just the JSON
reports. The probe creates a disposable child of each new result directory,
then releases its logs and overlay on normal exit or a handled error. A forced
kill may leave that child behind. The option never sweeps earlier runs.
Use a short tmpfs output path to fit the panel socket. When using a memory
limited scope, check for reclaim pressure before comparing timing results.

```sh
python3 tests/ports/UnRosetta2/native_desktop.py \
  --cider build/native-loops/upstream/cider --gpu build/gpu-linux/bin/gpu-host \
  --stats --memory-at 90 --seconds 110 intel libc
python3 tests/ports/UnRosetta2/native_desktop.py \
  --cider build/native-loops/upstream/cider --gpu build/gpu-linux/bin/gpu-host \
  --reports-only --memory-at 78 --seconds 85 off libc intel intel libc off
CIDER_NATIVE_SHARED_MOVES=1 python3 tests/ports/UnRosetta2/native_desktop.py \
  --cider build/native-loops/upstream/cider --gpu build/gpu-linux/bin/gpu-host \
  --apfs-media /path/to/fwprep --memory-at 78 --seconds 84 off libc libc off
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

Timing runs use identity records without per-call clocks. The probe joins
the guest PID from setexec with the engine's host PID inside the launcher
namespace and the innermost NSpid of the launcher's Cider descendants.
`services.json` sums sampled CPU seconds for live instances of each
executable name. `processes.json` keeps their individual time series keyed
by the same namespace PID as `hosts.json`, with the last guest PID,
executable name and backend. An exec retains earlier process CPU time.
For interval comparisons, subtract samples of the same process and check
for gaps or restarts. A newly started process has its own counter. The
probe rejects an enabled run with no evidence of the requested backend.

Service milestones record the first observed successful setexec at 50 ms
polling intervals. The first shown GPU present does not identify the login
screen. `cpu.json` tracks cumulative user and system CPU of sampled Cider
descendants every two seconds. Short-lived tasks can be missed. Waited
child CPU times can omit processes that outlive their parent.
Repeat `--memory-at` to compare Cider processes before and after idle time.
For example, use `--memory-at 50 --memory-at 125 --seconds 145`.
The summary keeps the earliest sample in `memory` and lists all completed
samples in `memory_samples`, with requested and actual start times and scan
duration in seconds. Each scan sums RSS, PSS and private dirty pages across
live Cider processes. RSS counts shared pages once per mapping. GPU host
memory is excluded. With `--stats`, smaps also separates file-backed dyld
cache mappings, named JIT code and `a64:meta:*` indices. Unnamed copies
contribute only to totals. Leave time between scans and keep full smaps
scans outside measured interactions.
Timeout 124 is expected at the configured limit. Check the milestones, GPU
log and guest errors before interpreting any result.

## P7 rules and measurement

[The rule table](native_rule.h) pins one 26B131 page and four distinct
patterns. The constructor derives the checked instruction length from the
tick count. Both automatic guards and stopped calls use the same register,
memory and taken-branch contracts. The automatic thresholds above are
unchanged. The standalone stopped-context API retains its original defaults
of 8192 bytes for RW moves, 2048 for RO moves and 16384 for fills.

| Rule | Offset in verified page | Bytes per taken iteration | Ticks |
| --- | ---: | ---: | ---: |
| `move_stnp` | `0x1db8` | 32 | 6 |
| `move_stp` | `0x1e14` | 32 | 6 |
| `fill_stnp` | `0x1ad8` | 64 | 5 |
| `fill_stp` | `0x1b1c` | 64 | 5 |

Only `CIDER_NATIVE_LOOP_STATS=1` allocates counters and times calls.
Each active rule emits a cumulative `[native-rule]` line before the
`[native-loop]` total. The desktop probe writes `rules.json` keyed by
host PID and rule for snapshots that agree with the latest totals.
`snapshot` is the engine request count. Compare successive reports from
the same engine, never sum repeated snapshots.

* `hit_ns`, `decline_ns` and `invalid_ns` divide measured bridge CPU by
  outcome. Their sum over all rules is `bridge_ns`. A backend error can
  be a pre-write decline or a fatal invalid return. `invalid` counts the
  latter separately. No failed call contributes bytes or ticks.
* `n0` through `n3` use the same residual X2 bins as the aggregate.
  The bins count requests, including declined requests. `shared_moves`
  and `shared_bytes` count ordered replay within the move totals.
* The per-rule section of `unrosetta2_native_engine --bench` runs without
  statistics. It starts at each real loop PC with X2 = 48000 and varies
  the budget. The 1 KiB case triggers a threshold decline after the clamp.
  The 16 KiB case qualifies on both paths. Off, libc and Intel execute the
  same guest work, including any exit and resumption, with checks on the
  resulting CPU state and memory. Each signed delta is the median of
  **paired** off minus path CPU ns per quantum. Negative values mean a
  slowdown. These isolated deltas do not estimate desktop savings.

### Comparison experiment

WindowServer drag samples on 26B131 point to `__platform_memcmp` at
`0x185553170`. In the earlier four drag windows, 225 of 18454 samples
fell in this function and 195 at its vector block `0x185553190`. A later
profile had 484 of 18810 in the function, 431 at the vector block and
18 at the subtraction and branch block `0x1855531a8`. All 484 samples
belonged to guest thread 4099. The later file spans 46.35 seconds including
gaps around 32 seconds of dragging. WindowServer reported 742 dropped
samples. The two sessions used different configurations.

Samples measure CPU occupancy. The final column of a JIT sample is the
host instruction offset. Neither call lengths nor equal prefix lengths
can be recovered from it. A diagnostic run needs the original entry X2,
readable span eligibility and early mismatches. For N > 16 each equal
main vector costs eight guest instructions in two blocks. The first
unequal vector takes the mismatch branch after six. The overlapping final
vector stays on the ARM path. The existing copy and fill model cannot
represent that early exit.

The separate `CompareLoop` requires an already stopped Guest and a verified
code page. It compares exactly one 16-byte vector pair at a time, stops at
the first mismatch and preserves the vector mask for the ARM continuation.
A caller charges the returned ticks once. On a decline it resumes the
untouched context.

Run `unrosetta2_native_compare_differential_test` with the same
`CIDER_NATIVE_ARM_DSC_01` as the bulk differential tests. Pass `--bench`
to measure early mismatches as well as long equal prefixes. On 26B131
the median of five independent runs of the 16 KiB equal case dropped
from 8306 to 707 ns including an extra engine stop. A mismatch at byte
17 took 334 ns instead of 132 ns. Length alone cannot predict the saving.

### Automatic comparison, disabled by default

Set `CIDER_NATIVE_COMPARE=1` together with `CIDER_NATIVE_LOOPS=libc` or
`intel`. The main cache UUID and bulk page must already match. Failure to
bind the separate comparison page leaves the four bulk entries intact.
Comparison uses Cider's SSE2 implementation in both modes. Rebuild the
private Dynarmic stage and its consumers together for the fifth config slot.

* The first 16-byte comparison runs in ARM. Only the equal fallthrough
  from the block at page offset `0x317c` to `0x31a8` has a guard. The
  JIT requires residual X2 ≥ 1024 (input ≥ 1040 bytes) and ≥ 512 ticks
  remaining after this block. The first-vector mismatch, shorter lengths
  and shorter budgets never call the bridge.
* The bridge stages the two instructions SUBS/B.HI, then validates and
  executes the vector loop. A decline resumes at SUBS with no charge.
  The recurring `0x3190` → `0x31a8` edge has no probe. A quantum that
  resumes inside the loop continues on ARM, even for a very large input.
* With statistics enabled, `rule=memcmp` counts only native bytes and
  includes the two staged ticks on a hit. Totals include comparisons.
  The move and fill counts and histograms still cover only bulk operations.

With the ARM .01 input set, run `unrosetta2_native_engine` for automatic
entry, budget, fault and invalidation differentials. Run
`taskset -c 4 unrosetta2_native_engine --compare-bench` to compare libc
mode with and without automatic comparison. The following are medians of
three runs on CPU 4 using the 71a9fe9a private stage plus this patch and
a targeted Clang 21 link. Each run uses nine alternating pairs of batches
of 32 guest calls per SVC. Values are thread CPU ns/call.

| Bytes | First mismatch, zero-based | libc | libc + compare |
| ---: | ---: | ---: | ---: |
| 512 | equal | 227.7 | 232.3 |
| 1040 | equal | 450.0 | 166.6 |
| 16384 | 0 | 18.5 | 19.0 |
| 16384 | 17 | 25.0 | 129.6 |
| 16384 | 8192 | 3528.7 | 328.8 |
| 16384 | equal | 7056.9 | 563.9 |

This experiment favors long equal prefixes. A mismatch in the second
vector still pays for an engine exit. The drag samples do not establish
the prefix distribution or a desktop speedup.

### P7 screening beyond memcmp

[candidates.py](candidates.py) reads existing P5 logs offline. It uses the
[P5 reader](../../../../scripts/unrosetta2-profile.py) for the slide-zero DSC,
checks the 26B131 UUID, both 16 KiB page digests and six function starts,
and reports each input and PID separately. Pass the main cache file. Only
use `--assume-26b131` for independently identified recordings without UUIDs.
A recorded mismatch always fails. The optional counter log needs that flag
unless it also contains a sampler identity record. Keep reports local.

```sh
python3 -B tests/ports/UnRosetta2/native_candidates_test.py
python3 -B ports/arch/arm64/native_bridge/candidates.py --dsc "$dsc" \
  --assume-26b131 --counts "$counts" "$profile/logs/boot.log" \
  "$profile/first.log.prof" "$profile/warm.log.prof" \
  "$profile/drag.log.prof" "$profile/cc.log.prof" > candidates.json
CIDER_NATIVE_ARM_DSC_01="$dsc.01" \
  "$build/unrosetta2/native_bridge/unrosetta2_native_engine" --string-bench
```

The early profDesk1 recording predates cache identity logging and the
cold-code attribution fix. Its full log contains 244,156 execution-thread
CPU samples, including 176,952 JIT samples, with another 18,848 lost. The
five string functions together account for 698 samples (0.286% of all).
The separate memcmp row provides a check against the earlier experiment.

| 26B131 function | Entry PC | Samples | At entry | Later vector only | First or later vector | Loop check |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| strlen | `185552b40` | 407 | 147 | 74 | 0 | 0 |
| strnlen | `185552aa0` | 15 | 2 | 0 | 0 | 1 |
| strcmp Base | `1855570f0` | 244 | 12 | 0 | 22 | 2 |
| strncmp Base | `185557370` | 18 | 2 | 0 | 2 | 0 |
| memchr | `185553060` | 14 | 2 | 4 | 0 | 1 |
| memcmp | `185553170` | 1048 | 30 | 725 | 0 | 45 |

Columns show selected block roles. The JSON also records setup, alignment,
first-vector, short and tail blocks and all observed offsets. Each PC
identifies a JIT block. An entry sample gives no call count. In particular,
`strcmp+0x08` can branch back to the entry while aligning the first pointer.
`strlen+0x34` tests the initial masked vector. Only `+0x30` loads a later
vector, possibly after just one byte at the end of the first aligned span.
`strcmp+0x90` and `strncmp+0xb0` serve both first and subsequent iterations.
The host offset gives no scan length, match position or branch outcome.

| Process / window | CPU samples | Five functions | Later only | Mixed | Check | Math | Vector |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Finder, full | 41234 | 249 | 8 | 7 | 1 | 4 | 14 |
| WindowServer, full | 123543 | 318 | 62 | 7 | 1 | 74 | 4 |
| Dock, full | 5503 | 9 | 0 | 0 | 0 | 0 | 17 |
| ControlCenter, full | 73876 | 122 | 8 | 10 | 2 | 2 | 0 |
| Finder, first open | 7325 | 38 | 2 | 1 | 0 | 2 | 5 |
| Finder, reopen | 12595 | 96 | 0 | 1 | 1 | 1 | 4 |
| WindowServer, eight drags | 18810 | 37 | 6 | 0 | 0 | 27 | 0 |
| ControlCenter, first menu | 4133 | 20 | 0 | 0 | 1 | 1 | 0 |

The four windows are subsets of the full log. On Finder reopen, 39 of 63
strcmp samples hit the scalar alignment block at `+0x08`. The independent
count5 capture records the matching UUID for all four processes. It shows
2,139,726 Finder transitions from that block to entry and 268,337 aligned
vector self-links. The top-128 reports cover only
604,464,396 of 1,922,196,213 Finder block entries. Edges are lower bounds.
They cannot supply the missing length distribution for profDesk1.

All of libsystem_m contributed 80 samples, led by powf (21), log (17)
and log2f (16). The vector screen includes vImage, Accelerate, vecLib,
selected numerical libraries and platform pattern fills. Only vImage (31)
and memset_pattern16 (4) appeared. Ten samples hit Dock's
`_vTransformTRCParametric_PlanarF_vec`. Module totals include setup work
and exclude inlined arithmetic elsewhere.

The string benchmark runs the five original ARM functions with hooks off.
It checks the return value after each batch of 32 calls per SVC. The first
NUL, first differing byte and memchr target share a zero-based position.
Bounds stay at 16385 including cases at and beyond the limit. Values below
are thread CPU ns/call on CPU 7, medians of three runs of seven rounds
using a targeted Clang 21 link against the existing all-options build.

| Pointer offsets | Position | strlen | strnlen | strcmp | strncmp | memchr |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3, 7 | 0 | 85.0 | 89.9 | 16.4 | 17.9 | 66.7 |
| 3, 7 | 64 | 175.9 | 183.9 | 249.8 | 261.2 | 160.1 |
| 3, 7 | 1024 | 1486.5 | 1571.2 | 1851.8 | 1870.7 | 1608.3 |
| 3, 7 | 16384 | 22522.8 | 23520.0 | 28235.5 | 28150.2 | 24145.3 |
| 0, 0 | 16384 | 22488.4 | 23529.1 | 25888.6 | 27188.5 | 24224.1 |

Keep these functions on ARM. Even counting every mixed block and loop
check alongside all 78 later-vector samples gives only 106 of 244,156
samples (0.043%) for the five scans. That is a generous measure of
observed loop coverage. Sampling loss, block boundaries, short scans and
bridge overhead prevent a desktop speedup estimate. If a future workload
changes this ranking, check `strlen+0x30` first and measure consecutive
readable vectors before considering a guard.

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

## Direct self-link experiment

On `c0a475a9` the engine benchmark ran before and after the self-link
change on CPU 4, alternating in ABBA order three times. Each cell below
is the median of six runs in thread CPU ns per guest call.

| Operation | libc before | libc after | Intel before | Intel after |
| --- | ---: | ---: | ---: | ---: |
| 1 KiB writable-source copy | 129.8 | 116.6 | 127.5 | 110.6 |
| 1 KiB fill | 66.6 | 53.5 | 67.0 | 52.5 |
| 16 KiB writable-source copy | 321.3 | 321.6 | 677.2 | 678.0 |

The 1 KiB cases stay below the native threshold. Their original ARM
loops avoid repeated guards. The 16 KiB cases already spend most of
their iterations in a single native batch. The 64-byte writable-source
libc results varied from 19.1 to 30.5 ns before and 18.8 to 29.4 ns
after, with medians of 20.4 and 23.9 ns.

One completed pair used the same patched binary with APFS media, full
launchd and a 1440×900 GPU window. Off and libc with shared moves both
recorded 104 setexec events, a black window at 55 s and a login screen
at 57 s. Sampled CPU by 76 s was 270.87 and 275.73 s respectively.
WindowServer used 7.35 and 6.99 CPU seconds between 64 and 76 s. This
pair compares runtime modes. It cannot isolate the self-link change or
establish a desktop speedup. The reverse pair was interrupted.
