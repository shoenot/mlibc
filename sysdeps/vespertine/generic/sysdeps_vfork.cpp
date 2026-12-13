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
//  - setpgid in the child takes effect when it execs: its spawn joins the group.
//  - Other threads see the child's fd table and cwd while it runs. They can't change
//    the fd table (it's locked until the child finishes) but lock-free readers, such as
//    read() and write() on an fd, act on the child's table.
//  - exit() (not _exit) runs the parent's atexit handlers and flushes its stdio, as it
//    would on Linux. POSIX leaves that undefined; use _exit.
//  - One thread at a time runs vfork children. vfork from another thread fails with
//    EAGAIN. A vfork child may vfork again, up to VFORK_DEPTH_MAX deep; each level saves
//    and restores its parent's state the same way.
//  - A grandchild that becomes a process is ours, not its vfork parent's: waitpid here
//    reports it once that parent has ended.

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

// By nesting level: g_contexts[i] resumes the parent of the child at depth i + 1.
VforkContext g_contexts[VFORK_DEPTH_MAX];
HandleID g_saved_cwds[VFORK_DEPTH_MAX];
mode_t g_saved_umasks[VFORK_DEPTH_MAX];
// tid of the thread running vfork children, 0 when there are none
unsigned int g_owner;
// how many vfork children are running on g_owner's thread; only that thread touches it
size_t g_depth;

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

    if (mlibc::vfork_child_active()) {
        // a vfork child forking again nests on the same thread
        if (mlibc::g_depth == mlibc::VFORK_DEPTH_MAX) {
            errno = EAGAIN;
            return nullptr;
        }
    } else {
        unsigned int expected = 0;
        if (!__atomic_compare_exchange_n(&mlibc::g_owner, &expected, mlibc::this_tid(), false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            errno = EAGAIN;
            return nullptr;
        }
    }

    const size_t level = mlibc::g_depth++;
    mlibc::vfork_save_fds(level);
    mlibc::g_saved_cwds[level] = g_cwd_handle;
    mlibc::g_saved_umasks[level] = g_umask;
    mlibc::vfork_save_signals(level);
    mlibc::vfork_reset_pgid(level);
    return &mlibc::g_contexts[level];
}

namespace mlibc {

namespace {

[[noreturn]] void resume_parent(pid_t pid) {
    const size_t level = --g_depth;

    // Signals first: until they're restored, any that arrive are deferred to the parent.
    uint64_t deferred = vfork_restore_signals(level);

    // a child's cwd is either its parent's or one it opened with chdir
    if (g_cwd_handle != g_saved_cwds[level] && g_cwd_handle != VESPERTINE_HANDLE_CWD)
        sys_close(g_cwd_handle);
    g_cwd_handle = g_saved_cwds[level];
    g_umask = g_saved_umasks[level];

    vfork_restore_fds(level);
    if (level == 0)
        __atomic_store_n(&g_owner, 0, __ATOMIC_RELEASE);

    // Signals sent to the process while its children ran, now that it's back (none
    // when this parent is itself a vfork child).
    vfork_deliver_signals(deferred);
    __mlibc_vfork_resume(&g_contexts[level], pid);
}

} // namespace

bool vfork_child_active() {
    unsigned int owner = __atomic_load_n(&g_owner, __ATOMIC_ACQUIRE);
    return owner && owner == this_tid();
}

size_t vfork_level() {
    return g_depth - 1;
}

bool vfork_in_progress() {
    return __atomic_load_n(&g_owner, __ATOMIC_ACQUIRE) != 0;
}

bool vfork_holds_cwd(HandleID handle) {
    if (!__atomic_load_n(&g_owner, __ATOMIC_ACQUIRE))
        return false;
    // any parent still waiting may need it back
    for (size_t i = 0; i < g_depth; i++) {
        if (handle == g_saved_cwds[i])
            return true;
    }
    return false;
}

void vfork_child_exec(pid_t pid) {
    resume_parent(pid);
}

void vfork_child_exit(int wait_status) {
    resume_parent(record_finished_child(wait_status));
}

} // namespace mlibc
