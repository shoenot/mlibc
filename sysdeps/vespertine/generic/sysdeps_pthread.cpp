#include "sysdeps_shared.hpp"

#include <mlibc/lock.hpp>
#include <mlibc/tcb.hpp>
#include <mlibc/threads.hpp>

extern "C" void __rtld_releaseTcb(Tcb *);

namespace {

constexpr size_t pageSize = 4096;
constexpr size_t minStackSize = 16 * 1024;
constexpr unsigned detached = 1;
constexpr unsigned exited = 2;

SyscallResult invokeThread(HandleID handle, ThreadOp op) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Thread;
    inv.thread._0 = op;
    return sys_invoke(handle, &inv);
}

// The parent publishes the handle and real thread ID before the start routine runs.
[[noreturn, gnu::no_stack_protector]] void startThread(Tcb *tcb) {
    int tid;
    while (!(tid = __atomic_load_n(&tcb->tid, __ATOMIC_ACQUIRE)))
        sys_futex_wait(reinterpret_cast<uintptr_t>(&tcb->tid), 0);
    if (tid < 0)
        sys_thread_terminate(1);

    if (mlibc::Sysdeps<TpSet>()(tcb))
        __builtin_trap();

    tcb->invokeThreadFunc(tcb->managedEntry, tcb->managedArg);
    mlibc::thread_exit(tcb->returnValue);
}

void releaseDetached(Tcb *tcb) {
    auto handle = tcb->managedHandle;
    __rtld_releaseTcb(tcb);
    sys_close(handle);
}

} // namespace

namespace mlibc {

int Sysdeps<ManagedThreadCreate>::operator()(void *ptr, void *entry, void *arg,
        void *stackAddr, size_t stackSize, size_t guardSize) {
    if (stackAddr || !guardSize || guardSize > pageSize)
        return ENOTSUP;
    if (stackSize < minStackSize || stackSize > SIZE_MAX - pageSize)
        return EINVAL;

    auto tcb = static_cast<Tcb *>(ptr);
    tcb->stackSize = (stackSize + pageSize - 1) & ~(pageSize - 1);
    tcb->guardSize = pageSize;
    tcb->managedEntry = entry;
    tcb->managedArg = arg;
    tcb->managedExitState = tcb->isJoinable ? 0 : detached;

    ensure_handles();
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Proc;
    inv.proc._0.tag = ProcOp::Tag::ProcOp_SpawnThread;
    inv.proc._0.spawn_thread = {
        reinterpret_cast<uintptr_t>(startThread),
        reinterpret_cast<uintptr_t>(tcb),
        tcb->stackSize,
        8, // Normal thread priority.
    };

    auto spawn = sys_invoke(g_self_handle, &inv);
    if (spawn.error == SysError::OutOfMemory || spawn.error == SysError::PoolExhausted)
        return EAGAIN;
    if (auto error = map_error(spawn.error))
        return error;

    auto handle = static_cast<HandleID>(spawn.value);
    auto id = invokeThread(handle, ThreadOp::ThreadOp_GetID);
    auto tid = &tcb->tid;
    // The futex mutex word reserves the high bits for flags.
    if (id.error != SysError::Success || !id.value || id.value > FutexLock::ownerMask) {
        __atomic_store_n(tid, -1, __ATOMIC_RELEASE);
        sys_futex_wake(reinterpret_cast<uintptr_t>(tid), 1);
        invokeThread(handle, ThreadOp::ThreadOp_Join);
        sys_close(handle);
        return EAGAIN;
    }

    register_signal_thread(tcb, entry);
    tcb->managedHandle = handle;
    __atomic_store_n(tid, static_cast<int>(id.value), __ATOMIC_RELEASE);
    sys_futex_wake(reinterpret_cast<uintptr_t>(tid), 1);
    return 0;
}

int Sysdeps<ManagedThreadJoin>::operator()(void *ptr) {
    auto tcb = static_cast<Tcb *>(ptr);
    if (tcb == get_current_tcb())
        return EDEADLK;
    if (!tcb->managedHandle)
        return ENOTSUP;

    auto joined = invokeThread(tcb->managedHandle, ThreadOp::ThreadOp_Join);
    if (auto error = map_error(joined.error))
        return error;
    // Synchronize with the pthread return value written before ThreadExit.
    if (!__atomic_load_n(&tcb->didExit, __ATOMIC_ACQUIRE))
        return ESRCH;
    sys_close(tcb->managedHandle);
    return 0;
}

int Sysdeps<ManagedThreadDetach>::operator()(void *ptr) {
    auto tcb = static_cast<Tcb *>(ptr);
    if (!tcb->managedHandle)
        return ENOTSUP;

    int expected = 1;
    if (!__atomic_compare_exchange_n(&tcb->isJoinable, &expected, 0, false,
            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return EINVAL;

    if (__atomic_fetch_or(&tcb->managedExitState, detached, __ATOMIC_ACQ_REL) & exited)
        releaseDetached(tcb);
    return 0;
}

void Sysdeps<ThreadExit>::operator()() {
    auto tcb = get_current_tcb();
    unregister_signal_thread(tcb);
    if (!tcb->managedHandle)
        sys_thread_terminate(0);

    // The allocator needs a thread ID and canary even while freeing this thread's TLS.
    // The kernel keeps this stack mapped until the thread stops executing.
    Tcb exitTcb{};
    exitTcb.selfPointer = &exitTcb;
    exitTcb.tid = tcb->tid;
    exitTcb.stackCanary = tcb->stackCanary;
    if (Sysdeps<TpSet>()(&exitTcb))
        __builtin_trap();

    // Once exited is visible, a concurrent detach may release the original TCB.
    if (__atomic_fetch_or(&tcb->managedExitState, exited, __ATOMIC_ACQ_REL) & detached)
        releaseDetached(tcb);
    sys_thread_terminate(0);
}

} // namespace mlibc
