// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A · A1 (entry): x86_64 guest entry/exit switch.
//
// Calling convention (System V AMD64):
//   rdi = EntryCallState* state
//
// enter:
//   - Preserves the host 128-byte red zone [R-128, R) below the host RSP on
//     entry by skipping it before allocating the host save frame.
//   - Saves host RFLAGS, callee-saved GPRs and full FXSAVE64 state (XMM0-15,
//     x87, MXCSR, x87 control word) in a 16-byte aligned HostEntryFrame.
//   - Selects guest stack convention from state->entry_mode:
//       ENTRY_MODE_CALL_FRAME (0): builds a fresh 16-byte aligned guest call
//         frame below state->stack_pointer: return stub at [rsp], arg6 at
//         [rsp+8], arg7 at [rsp+16], guest entry rsp % 16 == 8, leaving
//         [rsp-128, rsp) as the guest red zone.
//       ENTRY_MODE_PROCESS_START (1): Darwin _start ABI; guest rsp is exactly
//         state->stack_pointer (16-byte aligned), [rsp] == argc,
//         [rsp+8] == argv[0]; A1 never writes the guest stack.
//       ENTRY_MODE_THREAD_ENTRY (2): Darwin bsdthread_create/workqueue thread
//         ABI; the entry stub (`_thread_start`/`_start_wqthread`) is entered
//         with rsp % 16 == 0 (return stub + stack args installed at rsp =
//         aligned-32). The stub builds its own `push 0; push rbp` frame, so it
//         must see rsp % 16 == 0 or the callee's aligned `movaps` spills fault.
//   - Loads SysV argument registers from state->args, mirrors arg3 into r10
//     (Darwin syscall register convention), installs masked status flags and
//     jumps to state->entry_rip.
//
// exit:
//   - call_frame guests return with `ret` to the return stub installed on
//     their stack; process_start guests exit via SYS_exit and the backend
//     redirects RIP to the global return stub with rsp == initial_rsp.
//   - The global return stub cider_x86_64_guest_return_stub resolves the
//     active EntryCallState via a host TLS slot (never trusting guest
//     registers), captures RAX/RDX/RFLAGS/RSP, switches back to the host
//     frame, restores FXSAVE64 state, RFLAGS and callee-saved GPRs, restores
//     the host RSP and returns 0 in RAX.

#include "entry_offsets.inc"

// Assembler-side assertions: these fail the build if the generated offsets
// ever stop matching the alignment assumptions above.
.if (ENTRY_FRAME_SIZE & 15) != 0
.error "ENTRY_FRAME_SIZE must be a multiple of 16"
.endif
.if (ENTRY_FRAME_OFF_FXSAVE & 15) != 0
.error "ENTRY_FRAME_OFF_FXSAVE must be 16-byte aligned"
.endif
.if (ENTRY_FRAME_ALLOC & 15) != 8
.error "ENTRY_FRAME_ALLOC must yield a 16-byte aligned frame"
.endif
.if (ENTRY_HOST_REDZONE & 15) != 0
.error "ENTRY_HOST_REDZONE must be a multiple of 16"
.endif
.if (ENTRY_GUEST_FRAME_RESERVE & 15) != 8
.error "ENTRY_GUEST_FRAME_RESERVE must leave guest rsp % 16 == 8"
.endif
.if (ENTRY_THREAD_ENTRY_FRAME_RESERVE & 15) != 0
.error "ENTRY_THREAD_ENTRY_FRAME_RESERVE must leave guest rsp % 16 == 0"
.endif
.if ENTRY_GUEST_STATUS_FLAGS_MASK != 0x8d7
.error "ENTRY_GUEST_STATUS_FLAGS_MASK changed without updating enter.S tests"
.endif

.text
.p2align 4
.globl cider_x86_64_enter_asm
.type cider_x86_64_enter_asm, @function
cider_x86_64_enter_asm:
    // %rdi = EntryCallState*
    //
    // Skip the host red zone with LEA (does not modify RFLAGS) and save host
    // RFLAGS before any flag-clobbering instruction.  pushfq writes below the
    // red zone, never inside [R-128, R).
    leaq ENTRY_HOST_REDZONE_OFFSET(%rsp), %rsp
    pushfq
    popq %rax
    leaq ENTRY_FRAME_ALLOC_OFFSET(%rsp), %rsp

    // %rsp now points at HostEntryFrame and is 16-byte aligned.
    fxsave64 ENTRY_FRAME_OFF_FXSAVE(%rsp)
    movq %rax, ENTRY_FRAME_OFF_HOST_RFLAGS(%rsp)
    leaq ENTRY_FRAME_TO_HOST_RSP(%rsp), %rax
    movq %rax, ENTRY_FRAME_OFF_HOST_RSP(%rsp)
    movq %rdi, ENTRY_FRAME_OFF_STATE_PTR(%rsp)
    movq %rbx, ENTRY_FRAME_OFF_HOST_RBX(%rsp)
    movq %rbp, ENTRY_FRAME_OFF_HOST_RBP(%rsp)
    movq %r12, ENTRY_FRAME_OFF_HOST_R12(%rsp)
    movq %r13, ENTRY_FRAME_OFF_HOST_R13(%rsp)
    movq %r14, ENTRY_FRAME_OFF_HOST_R14(%rsp)
    movq %r15, ENTRY_FRAME_OFF_HOST_R15(%rsp)

    // Publish the host frame for the return stub.
    movq %rsp, ENTRY_STATE_OFF_HOST_FRAME(%rdi)
    movq %rdi, %r11

    // Select guest stack convention from state->entry_mode.
    cmpq $ENTRY_MODE_CALL_FRAME, ENTRY_STATE_OFF_ENTRY_MODE(%r11)
    je .Lcider_call_frame_entry
    cmpq $ENTRY_MODE_THREAD_ENTRY, ENTRY_STATE_OFF_ENTRY_MODE(%r11)
    je .Lcider_thread_entry
    jmp .Lcider_process_start_entry

.Lcider_call_frame_entry:
    // call_frame: build the aligned guest call frame below state->stack_pointer.
    movq ENTRY_STATE_OFF_STACK_POINTER(%r11), %rax
    andq $-16, %rax
    subq $ENTRY_GUEST_FRAME_RESERVE, %rax
    leaq cider_x86_64_guest_return_stub(%rip), %rdx
    movq %rdx, ENTRY_GUEST_RET_SLOT_OFFSET(%rax)
    movq ENTRY_STATE_OFF_ARG6(%r11), %rdx
    movq %rdx, ENTRY_GUEST_ARG6_SLOT_OFFSET(%rax)
    movq ENTRY_STATE_OFF_ARG7(%r11), %rdx
    movq %rdx, ENTRY_GUEST_ARG7_SLOT_OFFSET(%rax)
    movq %rax, %rbx
    jmp .Lcider_guest_enter_common

.Lcider_thread_entry:
    // thread_entry: Darwin bsdthread_create/workqueue ABI. The entry stub
    // (`_thread_start` / `_start_wqthread`) expects rsp % 16 == 0 so that its
    // own `push 0; push rbp` frame keeps the callee's 16-byte-aligned `movaps`
    // spills aligned. Reserve a multiple of 16 (32) so rsp % 16 == 0, while
    // still installing the A1 return stub and stack-arg slots below the stack
    // top (they are unused by thread entries but keep the return path uniform,
    // and every write stays strictly below the guest stack top).
    movq ENTRY_STATE_OFF_STACK_POINTER(%r11), %rax
    andq $-16, %rax
    subq $ENTRY_THREAD_ENTRY_FRAME_RESERVE, %rax
    leaq cider_x86_64_guest_return_stub(%rip), %rdx
    movq %rdx, ENTRY_GUEST_RET_SLOT_OFFSET(%rax)
    movq ENTRY_STATE_OFF_ARG6(%r11), %rdx
    movq %rdx, ENTRY_GUEST_ARG6_SLOT_OFFSET(%rax)
    movq ENTRY_STATE_OFF_ARG7(%r11), %rdx
    movq %rdx, ENTRY_GUEST_ARG7_SLOT_OFFSET(%rax)
    movq %rax, %rbx
    jmp .Lcider_guest_enter_common

.Lcider_process_start_entry:
    // process_start: Darwin _start stack ABI. Enter with rsp == initial_rsp
    // (16-byte aligned), [rsp] == argc, [rsp+8] == argv[0]. Do not modify the
    // guest stack before jumping to entry_rip.
    movq ENTRY_STATE_OFF_STACK_POINTER(%r11), %rbx

.Lcider_guest_enter_common:
    // Load guest argument registers (SysV + Darwin r10 alias for arg3).
    movq ENTRY_STATE_OFF_ARG0(%r11), %rdi
    movq ENTRY_STATE_OFF_ARG1(%r11), %rsi
    movq ENTRY_STATE_OFF_ARG2(%r11), %rdx
    movq ENTRY_STATE_OFF_ARG3(%r11), %rcx
    movq ENTRY_STATE_OFF_ARG4(%r11), %r8
    movq ENTRY_STATE_OFF_ARG5(%r11), %r9
    movq ENTRY_STATE_OFF_ARG3(%r11), %r10

    // Load masked guest arithmetic flags and the guest entry RIP.
    movq ENTRY_STATE_OFF_STATUS_FLAGS(%r11), %rbp
    andq $ENTRY_GUEST_STATUS_FLAGS_MASK, %rbp
    movq ENTRY_STATE_OFF_ENTRY_RIP(%r11), %r11

    // Apply guest RFLAGS while still on the host frame (push/pop balanced;
    // writes below the host frame, not into either red zone).
    pushq %rbp
    popfq

    // Switch to the guest stack and jump.  mov and jmp do not alter RFLAGS.
    movq %rbx, %rsp
    jmp *%r11
.size cider_x86_64_enter_asm, .-cider_x86_64_enter_asm

.p2align 4
.globl cider_x86_64_guest_return_stub
.type cider_x86_64_guest_return_stub, @function
cider_x86_64_guest_return_stub:
.Lcider_guest_return:
    // Entered via guest `ret` (call_frame) or via backend RIP redirection
    // (process_start SYS_exit). Resolves active EntryCallState via host TLS.
    movq cider_entry_active_state@gottpoff(%rip), %rcx
    movq %fs:(%rcx), %rcx

    // Capture guest return state.  pushfq/popq uses [rsp-8] temporarily,
    // which is above the guest red zone [guest_rsp_entry-128, guest_rsp_entry).
    movq %rax, ENTRY_STATE_OFF_GUEST_RAX(%rcx)
    movq %rdx, ENTRY_STATE_OFF_GUEST_RDX(%rcx)
    pushfq
    popq %rax
    movq %rax, ENTRY_STATE_OFF_GUEST_RFLAGS(%rcx)
    movq %rsp, ENTRY_STATE_OFF_GUEST_RSP(%rcx)

    // Switch back to the saved host frame.
    movq ENTRY_STATE_OFF_HOST_FRAME(%rcx), %rsp

    // Restore host FP/SIMD/x87 state and RFLAGS.  Everything after popfq up
    // to ret is flag-neutral (mov/ret only) so host RFLAGS stays intact.
    fxrstor64 ENTRY_FRAME_OFF_FXSAVE(%rsp)
    movq ENTRY_FRAME_OFF_HOST_RFLAGS(%rsp), %rax
    pushq %rax
    popfq
    movq ENTRY_FRAME_OFF_HOST_RBX(%rsp), %rbx
    movq ENTRY_FRAME_OFF_HOST_RBP(%rsp), %rbp
    movq ENTRY_FRAME_OFF_HOST_R12(%rsp), %r12
    movq ENTRY_FRAME_OFF_HOST_R13(%rsp), %r13
    movq ENTRY_FRAME_OFF_HOST_R14(%rsp), %r14
    movq ENTRY_FRAME_OFF_HOST_R15(%rsp), %r15
    movq ENTRY_FRAME_OFF_HOST_RSP(%rsp), %rsp
    movl $0, %eax
    ret
.size cider_x86_64_guest_return_stub, .-cider_x86_64_guest_return_stub

.section .note.GNU-stack,"",@progbits
