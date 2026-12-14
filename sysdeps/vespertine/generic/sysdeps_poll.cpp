#include "sysdeps_shared.hpp"

#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <sys/select.h>

namespace {

constexpr short read_events = POLLIN | POLLRDNORM;
constexpr short write_events = POLLOUT | POLLWRNORM;

constexpr size_t WAIT_MANY_MAX = 64;
constexpr size_t NO_SLOT = SIZE_MAX;

struct WaitSet {
    // One item per distinct handle: each fd's object, and each packet input's cursor event.
    WaitItem items[WAIT_MANY_MAX]{};
    size_t count = 0;
    bool invalid[WAIT_MANY_MAX]{};
    bool full = false;

    int snapshot() {
        int error = mlibc::wait_poll_handles(items, count, true, 0);
        if (error != EBADF)
            return error;
        // A launch can supply a standard descriptor whose native handle is absent.
        for (size_t i = 0; i < count; ++i) {
            error = mlibc::wait_poll_handles(&items[i], 1, true, 0);
            if (error == EBADF)
                invalid[i] = true;
            else if (error)
                return error;
        }
        return 0;
    }

    size_t add(HandleID handle, uint32_t signals) {
        size_t slot = 0;
        while (slot < count && items[slot].handle != handle)
            ++slot;
        if (slot == count) {
            if (count == WAIT_MANY_MAX) {
                full = true;
                return NO_SLOT;
            }
            items[count++].handle = handle;
        }
        items[slot].signal.bits |= signals;
        return slot;
    }
};

struct PollPins {
    mlibc::PollFdState fds[STATIC_FD_BOOTSTRAP_CAP]{};
    size_t count;

    ~PollPins() {
        for (size_t i = 0; i < count; ++i)
            mlibc::unpin_poll_fd(fds[i]);
    }
};

int monotonic_ns(size_t &now) {
    return mlibc::local_monotonic_ns(&now);
}

int wait_forever_without_fds() {
    uint32_t idle = 0;
    for (;;) {
        auto result = sys_futex_wait(reinterpret_cast<uintptr_t>(&idle), 0);
        if (result.error != SysError::Success && result.error != SysError::WouldBlock)
            return map_error(result.error);
    }
}

} // namespace

namespace mlibc {

int wait_poll_handles(WaitItem *items, size_t count, bool timed, size_t deadline_ns) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Wait;
    if (timed) {
        inv.wait._0.tag = WaitOp::Tag::WaitOp_ManyUntil;
        inv.wait._0.many_until = {reinterpret_cast<uintptr_t>(items), count, deadline_ns};
    } else {
        inv.wait._0.tag = WaitOp::Tag::WaitOp_Many;
        inv.wait._0.many = {reinterpret_cast<uintptr_t>(items), count};
    }
    return map_error(sys_invoke(g_self_handle, &inv).error);
}

static int poll_until(struct pollfd *fds, nfds_t count, bool timed, size_t deadline, HandleID event, int *num_events) {
    ensure_handles();
    if (count > g_fd_table.capacity)
        return EINVAL;
    if (count && !fds)
        return EFAULT;

    *num_events = 0;
    PollPins pins{{}, count};
    for (size_t i = 0; i < count; ++i) {
        if (fds[i].fd >= 0)
            pin_poll_fd(fds[i].fd, pins.fds[i]);
    }

    bool retried_immediately = false;
    for (;;) {
        WaitSet waits;
        size_t slots[STATIC_FD_BOOTSTRAP_CAP];
        constexpr size_t no_slot = NO_SLOT;
        OpenDescription *probed = nullptr;
        HandleID wake = 0;
        short projected = 0;
        bool retry = false;

        for (size_t i = 0; i < count; ++i) {
            auto &fd = fds[i];
            const auto &pin = pins.fds[i];
            fd.revents = 0;
            slots[i] = no_slot;

            if (fd.fd < 0)
                continue;
            if (!pin.handle) {
                fd.revents = POLLNVAL;
                continue;
            }
            if (!pin.description) {
                fd.revents = fd.events & (read_events | write_events);
                continue;
            }

            uint32_t signals = Signal::PEER_CLOSED;
            if (pin.input) {
                if (probed != pin.description) {
                    if (int error = probe_poll_input(pin.description, wake, projected, retry))
                        return error;
                    probed = pin.description;
                }
                fd.revents |= projected & (POLLERR | (fd.events & read_events));
                uint32_t cursor_mask = cursor_error;
                if (fd.events & read_events)
                    cursor_mask |= cursor_readable;
                if (!projected)
                    signals |= Signal::READABLE;
                else if (!(fd.events & read_events))
                    cursor_mask |= cursor_empty;
                waits.add(wake, cursor_mask);
            }
            if (pin.output && (fd.events & write_events))
                signals |= Signal::WRITABLE;
            slots[i] = waits.add(pin.handle, signals);
        }

        size_t signal_slot = event ? waits.add(event, Signal::USER_0) : NO_SLOT;
        // More distinct handles than one kernel wait can hold.
        if (waits.full)
            return ENOMEM;

        if (waits.count) {
            if (int error = waits.snapshot())
                return error;
        }

        if (event && (waits.items[signal_slot].pending.bits & Signal::USER_0))
            return EINTR;

        for (size_t i = 0; i < count; ++i) {
            auto &fd = fds[i];
            if (slots[i] != no_slot && waits.invalid[slots[i]]) {
                fd.revents = POLLNVAL;
            } else if (slots[i] != no_slot) {
                const auto pending = waits.items[slots[i]].pending.bits;
                if (pins.fds[i].output && (pending & Signal::WRITABLE))
                    fd.revents |= fd.events & write_events;
                if (pending & Signal::PEER_CLOSED)
                    fd.revents |= pins.fds[i].output ? POLLERR : POLLHUP;
            }
            if (fd.revents)
                ++*num_events;
        }

        if (*num_events)
            return 0;
        if (timed && !deadline) {
            if (!retry || retried_immediately)
                return 0;
            retried_immediately = true;
            continue;
        }
        if (!waits.count && !timed)
            return wait_forever_without_fds();


        if (timed) {
            size_t now;
            if (int error = monotonic_ns(now))
                return error;
            if (now >= deadline)
                return 0;
        }
        if (retry)
            continue;
        if (int error = wait_poll_handles(waits.items, waits.count, timed, deadline))
            return error;
    }
}

static int deadline_after(size_t seconds, size_t nanos, size_t &deadline) {
    if (!seconds && !nanos)
        return 0;
    size_t now;
    if (int error = monotonic_ns(now))
        return error;
    if (__builtin_mul_overflow(seconds, size_t{1000000000}, &deadline) ||
        __builtin_add_overflow(deadline, nanos, &deadline) ||
        __builtin_add_overflow(deadline, now, &deadline))
        deadline = SIZE_MAX;
    return 0;
}

int Sysdeps<Poll>::operator()(struct pollfd *fds, nfds_t count, int ms, int *num_events) {
    size_t deadline = 0;
    if (ms > 0) {
        if (int error = deadline_after(ms / 1000, (ms % 1000) * 1000000, deadline))
            return error;
    }
    return poll_until(fds, count, ms >= 0, deadline, 0, num_events);
}

int Sysdeps<Ppoll>::operator()(struct pollfd *fds, nfds_t count, const timespec *timeout,
        const sigset_t *mask, int *num_events) {
    size_t deadline = 0;
    if (timeout) {
        if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= 1000000000)
            return EINVAL;
        if (int error = deadline_after(timeout->tv_sec, timeout->tv_nsec, deadline))
            return error;
    }
    SignalWait wait{};
    if (int error = begin_signal_wait(wait, mask))
        return error;
    int error = poll_until(fds, count, timeout != nullptr, deadline, wait.event, num_events);
    end_signal_wait(wait);
    return error;
}

int Sysdeps<Pselect>::operator()(int num_fds, fd_set *read_set, fd_set *write_set, fd_set *except_set,
        const struct timespec *timeout, const sigset_t *sigmask, int *num_events) {
    if (num_fds < 0 || num_fds > FD_SETSIZE)
        return EINVAL;

    struct pollfd fds[FD_SETSIZE];
    nfds_t count = 0;
    for (int fd = 0; fd < num_fds; ++fd) {
        short events = 0;
        if (read_set && FD_ISSET(fd, read_set))
            events |= POLLIN;
        if (write_set && FD_ISSET(fd, write_set))
            events |= POLLOUT;
        if (except_set && FD_ISSET(fd, except_set))
            events |= POLLPRI;
        if (events)
            fds[count++] = {fd, events, 0};
    }

    int ready = 0;
    int e = Sysdeps<Ppoll>()(fds, count, timeout, sigmask, &ready);
    if (e)
        return e;

    for (nfds_t i = 0; i < count; ++i) {
        if (fds[i].revents & POLLNVAL)
            return EBADF;
    }

    if (read_set)
        FD_ZERO(read_set);
    if (write_set)
        FD_ZERO(write_set);
    if (except_set)
        FD_ZERO(except_set);

    int total = 0;
    for (nfds_t i = 0; i < count; ++i) {
        int fd = fds[i].fd;
        short wanted = fds[i].events, got = fds[i].revents;
        if ((wanted & POLLIN) && (got & (POLLIN | POLLHUP | POLLERR))) {
            FD_SET(fd, read_set);
            ++total;
        }
        if ((wanted & POLLOUT) && (got & (POLLOUT | POLLERR))) {
            FD_SET(fd, write_set);
            ++total;
        }
        if ((wanted & POLLPRI) && (got & POLLPRI)) {
            FD_SET(fd, except_set);
            ++total;
        }
    }
    *num_events = total;
    return 0;
}

} // namespace mlibc
