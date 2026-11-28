#include "sysdeps_shared.hpp"

#include <poll.h>

namespace {

constexpr short read_events = POLLIN | POLLRDNORM;
constexpr short write_events = POLLOUT | POLLWRNORM;

// ProcManager installs at most two distinct inherited I/O handles. libc's
// dup/dup2 keep the same native handle, so coalesce aliases in the wait set.
constexpr size_t max_streams = 2;
constexpr uint8_t no_stream = max_streams;

SysError wait_streams(WaitItem *items, size_t count, int timeout) {
    Invocation invocation{};
    invocation.tag = Invocation::Tag::Invocation_Wait;
    auto &wait = invocation.wait._0;

    if (timeout < 0) {
        wait.tag = WaitOp::Tag::WaitOp_Many;
        wait.many = {reinterpret_cast<uintptr_t>(items), count};
    } else {
        wait.tag = WaitOp::Tag::WaitOp_ManyTimed;
        wait.many_timed = {
            reinterpret_cast<uintptr_t>(items), count,
            static_cast<uintptr_t>(timeout) * 1000000,
        };
    }

    return sys_invoke(g_self_handle, &invocation).error;
}

int wait_empty(int timeout) {
    if (!timeout)
        return 0;
    if (timeout > 0)
        return map_error(wait_streams(nullptr, 0, timeout));

    // No producer can change the private futex word.
    uint32_t idle = 0;
    for (;;) {
        const auto error = sys_futex_wait(reinterpret_cast<uintptr_t>(&idle), 0).error;
        if (error != SysError::Success && error != SysError::WouldBlock)
            return map_error(error);
    }
}

} // namespace

namespace mlibc {

int Sysdeps<Poll>::operator()(struct pollfd *fds, nfds_t count, int timeout, int *num_events) {
    ensure_handles();
    if (count > g_fd_table.capacity)
        return EINVAL;
    if (count && !fds)
        return EFAULT;

    *num_events = 0;
    WaitItem streams[max_streams]{};
    size_t stream_count = 0;
    uint8_t slots[STATIC_FD_BOOTSTRAP_CAP];

    for (size_t i = 0; i < count; ++i) {
        auto &fd = fds[i];
        fd.revents = 0;
        slots[i] = no_stream;
        if (fd.fd < 0)
            continue;

        HandleID handle = 0;
        if (static_cast<size_t>(fd.fd) < g_fd_table.capacity)
            handle = g_fd_table.entries[fd.fd];

        if (!handle) {
            fd.revents = POLLNVAL;
        } else {
            const bool input = g_init_pkg && handle == g_init_pkg->source_handle;
            const bool output = g_init_pkg && handle == g_init_pkg->sink_handle;
            if (input || output) {
                size_t slot = 0;
                while (slot < stream_count && streams[slot].handle != handle)
                    ++slot;

                if (slot == stream_count) {
                    streams[slot].handle = handle;
                    streams[slot].signal = Signal::PEER_CLOSED;
                    ++stream_count;
                }
                slots[i] = slot;

                if (input && (fd.events & read_events))
                    streams[slot].signal.bits |= Signal::READABLE;
                if (output && (fd.events & write_events))
                    streams[slot].signal.bits |= Signal::WRITABLE;
            } else {
                // Filesystem opens are ready for normal I/O.
                fd.revents = fd.events & (read_events | write_events);
            }
        }

        if (fd.revents)
            ++*num_events;
    }

    if (!stream_count)
        return *num_events ? 0 : wait_empty(timeout);

    auto error = wait_streams(streams, stream_count, *num_events ? 0 : timeout);
    bool invalid[max_streams]{};
    if (error == SysError::InvalidHandle) {
        // A standard handle in the init package may be absent from the process.
        for (size_t slot = 0; slot < stream_count; ++slot) {
            error = wait_streams(&streams[slot], 1, 0);
            if (error == SysError::InvalidHandle)
                invalid[slot] = true;
            else if (error != SysError::Success)
                return map_error(error);
        }
    } else if (error != SysError::Success) {
        return map_error(error);
    }

    for (size_t i = 0; i < count; ++i) {
        const auto slot = slots[i];
        if (slot == no_stream)
            continue;

        auto &fd = fds[i];
        if (invalid[slot]) {
            fd.revents = POLLNVAL;
        } else {
            const auto pending = streams[slot].pending.bits;
            const auto handle = streams[slot].handle;
            if ((pending & Signal::READABLE) && handle == g_init_pkg->source_handle)
                fd.revents |= fd.events & read_events;
            if ((pending & Signal::WRITABLE) && handle == g_init_pkg->sink_handle)
                fd.revents |= fd.events & write_events;
            if (pending & Signal::PEER_CLOSED)
                fd.revents |= POLLHUP;
        }
        if (fd.revents)
            ++*num_events;
    }

    return 0;
}

} // namespace mlibc
