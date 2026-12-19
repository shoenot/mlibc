#pragma once
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <abi-bits/termios.h>
#include <new>
#include <abi/vespertine_abi.hpp>

constexpr static const CapabilityID CAP_FD_BASE = 0x10000;
constexpr static const CapabilityID CAP_FD_END = 0x13000;
constexpr static const size_t FD_PLAIN = 0;
constexpr static const size_t FD_PIPELINE_INPUT = 1;
constexpr static const size_t FD_PIPELINE_OUTPUT = 2;
// a POSIX image's child processes, handed to its replacement across execve: CAP_CHILD_BASE + index
constexpr static const CapabilityID CAP_CHILD_BASE = 0x13000;
constexpr static const CapabilityID CAP_CHILD_END = 0x14000;

enum vespertine_std_handle {
    VESPERTINE_HANDLE_ROOT = 0,
    VESPERTINE_HANDLE_SELF = 1,
    VESPERTINE_HANDLE_SOURCE = 2,
    VESPERTINE_HANDLE_SINK = 3,
    VESPERTINE_HANDLE_MEMORY_POOL = 4,
    VESPERTINE_HANDLE_CWD = 5,
    VESPERTINE_HANDLE_REPORT = 6,
};

struct SyscallResult {
    size_t value;
    SysError error;
};
