#pragma once
#include <stdint.h>
#include <stddef.h>
#include <abi/vespertine_mlibc.hpp>

extern "C" {
    SyscallResult sys_invoke(HandleID handle, const void *op);
    SyscallResult sys_close(HandleID handle);
    [[noreturn]] void sys_thread_terminate(uint32_t exit_code);
    SyscallResult sys_thread_yield();
    SyscallResult sys_futex_wait(uintptr_t addr, uint32_t expected);
    SyscallResult sys_futex_wake(uintptr_t addr, size_t count);
}

constexpr uint64_t NO_DEADLINE = UINT64_MAX;
constexpr uintptr_t CURSOR = UINTPTR_MAX;

inline SyscallResult sys_read(HandleID handle, uintptr_t offset, void *buffer, size_t len) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_Read;
    inv.read = {offset, reinterpret_cast<uintptr_t>(buffer), len};
    return sys_invoke(handle, &inv);
}

inline SyscallResult sys_write(HandleID handle, uintptr_t offset, const void *buffer, size_t len) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_Write;
    inv.write = {offset, reinterpret_cast<uintptr_t>(buffer), len};
    return sys_invoke(handle, &inv);
}

inline SyscallResult sys_set_size(HandleID handle, size_t size) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_SetSize;
    inv.set_size = {size};
    return sys_invoke(handle, &inv);
}

inline SyscallResult sys_terminate(HandleID handle, uint32_t reason) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_Terminate;
    inv.terminate = {reason};
    return sys_invoke(handle, &inv);
}

inline SyscallResult sys_describe(HandleID handle, View view, void *buffer, size_t len) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_Describe;
    inv.describe = {view, reinterpret_cast<uintptr_t>(buffer), len};
    return sys_invoke(handle, &inv);
}

inline SyscallResult sys_take(HandleID handle, void *buffer, size_t item_len, size_t max, uint64_t deadline_ns) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_Take;
    inv.take = {reinterpret_cast<uintptr_t>(buffer), item_len, max, deadline_ns};
    return sys_invoke(handle, &inv);
}

inline SyscallResult sys_wait(HandleID handle, uint32_t signals) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_Wait;
    inv.wait._0.bits = signals;
    return sys_invoke(handle, &inv);
}

// Replaces the whole state. The kernel applies clear before set.
inline SyscallResult sys_set_event(HandleID handle, uint32_t signals) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_SetEvent;
    inv.set_event.set.bits = signals;
    inv.set_event.clear.bits = Signal_USER_0.bits | Signal_USER_1.bits | Signal_USER_2.bits;
    return sys_invoke(handle, &inv);
}

inline SyscallResult sys_wait_many(WaitItem *items, size_t count, uint64_t deadline_ns) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_Local;
    inv.local._0.tag = LocalOp::LocalOp_WaitMany;
    inv.local._0.wait_many = {reinterpret_cast<uintptr_t>(items), count, deadline_ns};
    return sys_invoke(HandleID_LOCAL, &inv);
}

inline SyscallResult sys_open_any(HandleID root, HandleID start, const char *path, size_t len, uint8_t accept,
        AccessRights rights, AccessRights optional, AccessRights directory_rights, AccessRights directory_descendants) {
    Invocation inv{};
    inv.tag = Invocation::Invocation_Directory;
    inv.directory._0.tag = DirectoryOp::DirectoryOp_OpenAny;
    inv.directory._0.open_any = {
        start, reinterpret_cast<uintptr_t>(path), len, accept, rights, optional, directory_rights, directory_descendants,
    };
    return sys_invoke(root, &inv);
}
