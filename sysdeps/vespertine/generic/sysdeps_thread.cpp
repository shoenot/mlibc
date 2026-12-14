#include "sysdeps_shared.hpp"

namespace mlibc {

void Sysdeps<Exit>::operator()(int status) {
    ensure_handles();
#ifndef MLIBC_BUILDING_RTLD
    // A vfork child's _exit ends the child, not the process it borrowed.
    if (vfork_child_active())
        vfork_child_exit((status & 0xff) << 8);
#endif
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Proc;
    inv.proc._0.tag = ProcOp::Tag::ProcOp_Exit;
    inv.proc._0.exit.code = static_cast<uint8_t>(status);
    sys_invoke(g_self_handle, &inv);
    sys_thread_terminate(static_cast<uint8_t>(status));
}

int Sysdeps<TpSet>::operator()(void *tcb) {
    ensure_handles();
    ProcOp::ProcOp_SetFsBase_Body fs_body;
    fs_body.fs_base = reinterpret_cast<uintptr_t>(tcb);

    ProcOp proc_op;
    proc_op.tag = ProcOp::Tag::ProcOp_SetFsBase;
    proc_op.set_fs_base = fs_body;

    Invocation inv;
    inv.tag = Invocation::Tag::Invocation_Proc;
    inv.proc._0 = proc_op;

    SyscallResult res = sys_invoke(g_self_handle, &inv);
    return map_error(res.error);
}

int Sysdeps<FutexWait>::operator()(int *pointer, int expected, const struct timespec *time) {
    if (time) return ENOTSUP;
    SyscallResult res = ::sys_futex_wait(reinterpret_cast<uintptr_t>(pointer), expected);
    return map_error(res.error);
}

int Sysdeps<FutexWake>::operator()(int *pointer, bool wake_all) {
    size_t count = wake_all ? SIZE_MAX : 1;
    SyscallResult res = ::sys_futex_wake(reinterpret_cast<uintptr_t>(pointer), count);
    return map_error(res.error);
}

void Sysdeps<Yield>::operator()() {
    sys_thread_yield();
}

void Sysdeps<LibcLog>::operator()(const char *message) {
    ensure_handles();
    size_t remaining = strlen(message);

#ifdef MLIBC_BUILDING_RTLD
    // rtld has no pipeline layer. Pipelines take PublishPacket, not FileOp::Write, so try a
    // byte packet on fd 2's handle first; a redirected stderr (a file) falls through.
    HandleID handle = g_fd_table.capacity > 2 ? g_fd_table.entries[2] : 0;
    if (handle) {
        Invocation inv{};
        inv.tag = Invocation::Tag::Invocation_Socket;
        inv.socket._0.tag = SocketOp::Tag::SocketOp_PublishPacket;
        inv.socket._0.publish_packet = {
            9,      // KIND_BYTES
            0,      // blocking
            0, 0,   // no display
            reinterpret_cast<uintptr_t>(message), remaining,
        };
        if (sys_invoke(handle, &inv).error == SysError::Success)
            return;
    }
#endif
    while (remaining) {
        ssize_t written = 0;
        if (Sysdeps<Write>()(2, message, remaining, &written) || written <= 0)
            return;
        message += written;
        remaining -= static_cast<size_t>(written);
    }
}

void Sysdeps<LibcPanic>::operator()() {
    Sysdeps<LibcLog>()("\nmlibc panic!\n");
    Sysdeps<Exit>()(1);
}


} // namespace mlibc
