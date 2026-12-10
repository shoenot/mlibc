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

void Sysdeps<LibcLog>::operator()(const char *message) {
    size_t remaining = strlen(message);

#ifdef MLIBC_BUILDING_RTLD
    struct LogFrame {
        uint32_t magic;
        uint16_t version;
        uint16_t kind;
        uint32_t flags;
        uint32_t body_len;
        uint64_t payload_len;
        uint64_t display_len;
        char payload[256];
    };
    static_assert(offsetof(LogFrame, payload) == 32);

    while (remaining) {
        LogFrame frame{};
        size_t n = remaining < sizeof(frame.payload)
            ? remaining : sizeof(frame.payload);

        frame.magic = 0xc001ca75;
        frame.version = 2;
        frame.kind = 9; // KIND_BYTES
        frame.flags = 3; // START | END
        frame.body_len = static_cast<uint32_t>(16 + n);
        frame.payload_len = n;
        frame.display_len = UINT64_MAX;
        memcpy(frame.payload, message, n);

        ssize_t written = 0;
        size_t size = offsetof(LogFrame, payload) + n;
        if (Sysdeps<Write>()(2, &frame, size, &written)
                || written != static_cast<ssize_t>(size))
            return;

        message += n;
        remaining -= n;
    }
#else
    while (remaining) {
        ssize_t written = 0;
        if (Sysdeps<Write>()(2, message, remaining, &written) || written <= 0)
            return;
        message += written;
        remaining -= static_cast<size_t>(written);
    }
#endif
}

void Sysdeps<LibcPanic>::operator()() {
    Sysdeps<LibcLog>()("\nmlibc panic!\n");
    Sysdeps<Exit>()(1);
}


} // namespace mlibc
