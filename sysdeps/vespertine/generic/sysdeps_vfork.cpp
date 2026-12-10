#include "sysdeps_shared.hpp"

#include <mlibc/tid.hpp>

// vfork without fork.
//
// The vfork child runs on the parent's own thread, in the parent's memory, which is
// exactly what vfork promises: shared memory and a suspended parent. Until it execs or
// exits, process state the child may change (the fd table, the cwd, signal dispositions
// and mask) is saved and restored around it, so the parent never sees those changes.
//
// execve in the child spawns the new program from the child's fd table. _exit records a
// child that never became a process. Either way, we then restore the parent's state and
// return from vfork a second time, with the child's pid.
//
// Differences from a real vfork child:
//  - getpid() returns the parent's pid; the child has no process until it execs.
//  - Other threads see the child's fd table and cwd while it runs. They can't change
//    the fd table (it's locked until the child finishes) but lock-free readers, such as
//    read() and write() on an fd, act on the child's table.
//  - exit() (not _exit) runs the parent's atexit handlers and flushes its stdio, as it
//    would on Linux. POSIX leaves that undefined; use _exit.
//  - One vfork at a time per process. A second one, from any thread, fails with EAGAIN.

namespace mlibc {

namespace {

struct VforkContext {
    uintptr_t rip;
    uintptr_t rsp;
    uintptr_t rbx;
    uintptr_t rbp;
    uintptr_t r12;
    uintptr_t r13;
    uintptr_t r14;
    uintptr_t r15;
};

static_assert(offsetof(VforkContext, rip) == 0);
static_assert(offsetof(VforkContext, rsp) == 8);
static_assert(offsetof(VforkContext, rbx) == 16);
static_assert(offsetof(VforkContext, r15) == 56);

VforkContext g_context;
// tid of the thread running as the vfork child, 0 when there is none
unsigned int g_owner;
HandleID g_saved_cwd;

} // namespace

} // namespace mlibc

using mlibc::VforkContext;

extern "C" [[gnu::visibility("hidden")]] VforkContext *__mlibc_vfork_begin();
extern "C" [[gnu::visibility("hidden"), noreturn]] void __mlibc_vfork_resume(VforkContext *context, pid_t pid);

// vfork has to be the assembly itself: the context it saves must be the caller's, and
// a C wrapper's frame would be gone by the time we return through it a second time.
// The return address goes into the context rather than being read back off the stack,
// because the child is free to overwrite that slot once vfork has returned.
asm(R"(
    .pushsection .text
    .globl vfork
    .type vfork, @function
vfork:
    sub $8, %rsp
    call __mlibc_vfork_begin
    add $8, %rsp
    test %rax, %rax
    jz 1f
    mov (%rsp), %rdx
    mov %rdx, 0(%rax)
    lea 8(%rsp), %rdx
    mov %rdx, 8(%rax)
    mov %rbx, 16(%rax)
    mov %rbp, 24(%rax)
    mov %r12, 32(%rax)
    mov %r13, 40(%rax)
    mov %r14, 48(%rax)
    mov %r15, 56(%rax)
    xor %eax, %eax
    ret
1:
    mov $-1, %eax
    ret
    .size vfork, . - vfork

    .globl __mlibc_vfork_resume
    .hidden __mlibc_vfork_resume
    .type __mlibc_vfork_resume, @function
__mlibc_vfork_resume:
    mov 16(%rdi), %rbx
    mov 24(%rdi), %rbp
    mov 32(%rdi), %r12
    mov 40(%rdi), %r13
    mov 48(%rdi), %r14
    mov 56(%rdi), %r15
    mov 8(%rdi), %rsp
    mov %esi, %eax
    jmp *0(%rdi)
    .size __mlibc_vfork_resume, . - __mlibc_vfork_resume
    .popsection
)");

extern "C" VforkContext *__mlibc_vfork_begin() {
    mlibc::ensure_handles();

    unsigned int expected = 0;
    if (!__atomic_compare_exchange_n(&mlibc::g_owner, &expected, mlibc::this_tid(), false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        errno = EAGAIN;
        return nullptr;
    }

    mlibc::vfork_save_fds();
    mlibc::g_saved_cwd = g_cwd_handle;
    mlibc::vfork_save_signals();
    return &mlibc::g_context;
}

namespace mlibc {

namespace {

[[noreturn]] void resume_parent(pid_t pid) {
    // Signals first: until they're restored, any that arrive are deferred to the parent.
    uint64_t deferred = vfork_restore_signals();

    if (g_cwd_handle != g_saved_cwd && g_cwd_handle != VESPERTINE_HANDLE_CWD)
        sys_close(g_cwd_handle);
    g_cwd_handle = g_saved_cwd;

    vfork_restore_fds();
    __atomic_store_n(&g_owner, 0, __ATOMIC_RELEASE);

    // Signals sent to the parent while the child ran, now that the parent is back.
    vfork_deliver_signals(deferred);
    __mlibc_vfork_resume(&g_context, pid);
}

} // namespace

bool vfork_child_active() {
    unsigned int owner = __atomic_load_n(&g_owner, __ATOMIC_ACQUIRE);
    return owner && owner == this_tid();
}

bool vfork_holds_cwd(HandleID handle) {
    return __atomic_load_n(&g_owner, __ATOMIC_ACQUIRE) && handle == g_saved_cwd;
}

void vfork_child_exec(pid_t pid) {
    resume_parent(pid);
}

void vfork_child_exit(int wait_status) {
    resume_parent(record_finished_child(wait_status));
}

} // namespace mlibc
