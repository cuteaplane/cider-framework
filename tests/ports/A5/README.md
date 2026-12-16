# A5 (`image`) — x86_64 Mach-O parser, ImagePlan and initial stack

Phase 1A module for static x86_64 Mach-O images:

- `ports/arch/x86_64/image/macho.cpp` — strict thin little-endian `MH_MAGIC_64`
  (`0xfeedfacf`) and `CPU_TYPE_X86_64` (`0x01000007`) parser. Parses
  `LC_SEGMENT_64` and `LC_UNIXTHREAD` (`x86_THREAD_STATE64`, flavor 4, count
  42, entry `rip` at register slot 16), rejects `LC_LOAD_DYLINKER` and dynamic
  dylib commands, and populates `cider::api::ImagePlan`.
- `ports/arch/x86_64/image/plan.cpp` — `validate_image_plan` and
  `build_image_plan`: page alignment, half-open overlap, address overflow,
  zero-fill consistency, entry-inside-executable-segment check and stack
  validation.
- `ports/arch/x86_64/image/stack.cpp` — Darwin x86_64 initial guest stack:
  `[argc][argv...][NULL][envp...][NULL][apple...][NULL]` with strings at the
  top, 16-byte aligned `initial_rsp`, and at least 128 bytes of SysV red zone
  below `initial_rsp`.

There is no separate public header because the Phase 1A ownership contract
limits this module to `macho.cpp`, `plan.cpp`, `stack.cpp` and
`CMakeLists.txt`; the module API declarations are repeated at the top of each
source file and in the A5 test.

## Build and run

```sh
cmake -S ports -B build/a5
cmake --build build/a5 -j
ctest --test-dir build/a5 --output-on-failure -R a5_image_test
```
