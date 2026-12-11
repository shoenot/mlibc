#include "sysdeps_shared.hpp"

#include <frg/mutex.hpp>
#include <mlibc/lock.hpp>
#include <mlibc/tid.hpp>
#include <pthread.h>

// POSIX signals on top of native process-control requests.
//
// SIGINT and SIGTERM map onto ProcSignal::Interrupt and ::Terminate, they're the only
// signals that cross process boundaries (plus SIGKILL, which is never delivered). 
// Every other signal exists only inside this process: 
// they all work, but there's no native meaning to send it elsewhere.

namespace mlibc {

namespace {

// POSIX sets are mlibc-private: bit (sig - 1) for signals 1..64.
constexpr int MAX_SIGNAL = _NSIG - 1;
constexpr uint64_t bit(int sig) { return uint64_t{1} << (sig - 1); }
constexpr uint64_t UNCATCHABLE = bit(SIGKILL) | bit(SIGSTOP);

struct NativeSignal {
    int posix;
    ProcSignal kind;
};

constexpr NativeSignal NATIVE_SIGNALS[] = {
    {SIGINT, ProcSignal::Interrupt},
    {SIGTERM, ProcSignal::Terminate},
};

bool native_for(int sig, ProcSignal *kind) {
    if (sig == SIGKILL) {
        *kind = ProcSignal::Kill;
        return true;
    }
    for (const auto &entry : NATIVE_SIGNALS) {
        if (entry.posix == sig) {
            *kind = entry.kind;
            return true;
        }
    }
    return false;
}

// ProcSignalSet::bit()
constexpr uint64_t native_bit(ProcSignal kind) { return uint64_t{1} << static_cast<uint32_t>(kind); }

uint64_t to_native(uint64_t posix) {
    uint64_t native = 0;
    for (const auto &entry : NATIVE_SIGNALS)
        if (posix & bit(entry.posix))
            native |= native_bit(entry.kind);
    return native;
}

uint64_t from_native(uint64_t native) {
    uint64_t posix = 0;
    for (const auto &entry : NATIVE_SIGNALS)
        if (native & native_bit(entry.kind))
            posix |= bit(entry.posix);
    return posix;
}

FutexLock g_lock;
struct sigaction g_actions[MAX_SIGNAL + 1];
// Process-wide until EINTR needs a target thread; pthread_sigmask lands here too.
uint64_t g_blocked;
uint64_t g_pending;
HandleID g_receiver = HANDLE_NONE;
uint64_t g_native_caught;

// While vfork children run on g_vfork_owner's thread, the tables above are the innermost
// child's and these hold each parent's, by nesting level. Signals that arrive for the
// process wait in g_vfork_deferred until the outermost child is done.
unsigned int g_vfork_owner;
struct sigaction g_parent_actions[VFORK_DEPTH_MAX][MAX_SIGNAL + 1];
uint64_t g_parent_blocked[VFORK_DEPTH_MAX];
uint64_t g_parent_pending[VFORK_DEPTH_MAX];
uint64_t g_vfork_deferred;

bool is_default(const struct sigaction &action) { return action.sa_handler == SIG_DFL; }

// Signals whose default is to do nothing. There's no job control, so stops are ignored too.
bool default_ignores(int sig) {
    switch (sig) {
    case SIGCHLD: case SIGCONT: case SIGURG: case SIGWINCH:
    case SIGSTOP: case SIGTSTP: case SIGTTIN: case SIGTTOU:
        return true;
    default:
        return false;
    }
}

uint64_t from_sigset(const sigset_t *set) {
    uint64_t mask = 0;
    for (int sig = 1; sig <= MAX_SIGNAL; sig++)
        if (sigismember(set, sig) == 1)
            mask |= bit(sig);
    return mask & ~UNCATCHABLE;
}

void to_sigset(uint64_t mask, sigset_t *set) {
    sigemptyset(set);
    for (int sig = 1; sig <= MAX_SIGNAL; sig++)
        if (mask & bit(sig))
            sigaddset(set, sig);
}

// Signals we must see instead of the default action: caught or ignored ones, and blocked
// ones (which wait in g_pending). Only those with a native kind reach the kernel.
uint64_t wanted_locked() {
    uint64_t mask = g_blocked;
    for (int sig = 1; sig <= MAX_SIGNAL; sig++)
        if (!is_default(g_actions[sig]))
            mask |= bit(sig);
    return mask & ~UNCATCHABLE;
}

void deliver(uint64_t signals);

void *signal_thread(void *arg) {
    auto receiver = reinterpret_cast<HandleID>(arg);
    for (;;) {
        Invocation take{};
        take.tag = Invocation::Tag::Invocation_Notification;
        take.notification._0.tag = NotificationOp::Tag::NotificationOp_TakeNotification;
        SyscallResult taken = sys_invoke(receiver, &take);

        if (taken.error == SysError::WouldBlock) {
            Invocation wait{};
            wait.tag = Invocation::Tag::Invocation_Wait;
            wait.wait._0.tag = WaitOp::Tag::WaitOp_One;
            wait.wait._0.one._0 = Signal(Signal::READABLE);
            sys_invoke(receiver, &wait);
            continue;
        }
        if (taken.error != SysError::Success)
            return nullptr; // claim released: the process is ending
        deliver(from_native(static_cast<uint64_t>(taken.value)));
    }
}

// Starts the thread that delivers what receiver collects. On failure the receiver is closed,
// which releases the claim.
int start_signal_thread_locked(HandleID receiver) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t thread;
    int error = pthread_create(&thread, &attr, signal_thread, reinterpret_cast<void *>(receiver));
    pthread_attr_destroy(&attr);
    if (error) {
        sys_close(receiver); // closing the owner handle releases the claim
        return error;
    }

    g_receiver = receiver;
    return 0;
}

int start_receiver_locked(uint64_t native) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Proc;
    inv.proc._0.tag = ProcOp::Tag::ProcOp_ClaimNotifications;
    inv.proc._0.claim_notifications.signals = native;
    SyscallResult claim = sys_invoke(g_self_handle, &inv);
    if (claim.error != SysError::Success)
        return map_error(claim.error);
    return start_signal_thread_locked(static_cast<HandleID>(claim.value));
}

int set_native_mask(HandleID receiver, uint64_t native) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Notification;
    inv.notification._0.tag = NotificationOp::Tag::NotificationOp_SetMask;
    inv.notification._0.set_mask.signals = native;
    return map_error(sys_invoke(receiver, &inv).error);
}

// Takes a POSIX set; tells the kernel which native requests to hand us.
int sync_native_locked(uint64_t posix) {
    // The claim is the parent's. A vfork child's dispositions never reach the kernel.
    if (g_vfork_owner)
        return 0;

    uint64_t native = to_native(posix);
    if (native == g_native_caught)
        return 0;

    if (g_receiver == HANDLE_NONE) {
        if (int error = start_receiver_locked(native))
            return error;
    } else if (int error = set_native_mask(g_receiver, native)) {
        return error;
    }

    g_native_caught = native;
    return 0;
}

int send_native(HandleID process, ProcSignal kind) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Proc;
    inv.proc._0.tag = ProcOp::Tag::ProcOp_SendSignal;
    inv.proc._0.send_signal.code = static_cast<uint32_t>(kind);
    return map_error(sys_invoke(process, &inv).error);
}

[[noreturn]] void abort_process(int sig) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Proc;
    inv.proc._0.tag = ProcOp::Tag::ProcOp_Abort;
    inv.proc._0.abort.code = static_cast<uint32_t>(sig);
    sys_invoke(g_self_handle, &inv);
    // Termination has begun, by this call or an earlier one; retire this thread.
    sys_thread_terminate(128 + sig);
}

// Default action for a terminating signal. One with a native meaning ends the process
// natively, so the record says "terminated by Interrupt"; anything else aborts.
[[noreturn]] void die_by(int sig) {
    // A vfork child dies alone; the process it runs in is the parent's.
    if (vfork_child_active())
        vfork_child_exit(sig);

    ProcSignal kind;
    if (native_for(sig, &kind)) {
        {
            frg::unique_lock<FutexLock> guard{g_lock};
            sync_native_locked(wanted_locked() & ~bit(sig));
        }
        send_native(g_self_handle, kind);
    }
    abort_process(sig);
}

enum class Action { Nothing, Handle, Default };

Action classify_locked(int sig, struct sigaction *handler) {
    // The parent is suspended while a vfork child runs; its signals wait for it.
    if (g_vfork_owner && g_vfork_owner != this_tid()) {
        g_vfork_deferred |= bit(sig);
        return Action::Nothing;
    }

    if (g_blocked & bit(sig)) {
        g_pending |= bit(sig);
        return Action::Nothing;
    }

    struct sigaction &action = g_actions[sig];
    if (action.sa_handler == SIG_IGN)
        return Action::Nothing;
    if (is_default(action))
        return default_ignores(sig) ? Action::Nothing : Action::Default;

    *handler = action;
    if (action.sa_flags & SA_RESETHAND) {
        action = {};
        sync_native_locked(wanted_locked());
    }
    return Action::Handle;
}

void run_handler(int sig, const struct sigaction &action) {
    if (action.sa_flags & SA_SIGINFO) {
        siginfo_t info{};
        info.si_signo = sig;
        info.si_code = SI_USER;
        action.sa_sigaction(sig, &info, nullptr);
    } else {
        action.sa_handler(sig);
    }
}

// Delivers on the calling thread, outside the lock, so handlers may call sigaction/sigprocmask.
void deliver(uint64_t signals) {
    for (int sig = 1; sig <= MAX_SIGNAL; sig++) {
        if (!(signals & bit(sig)))
            continue;

        struct sigaction handler;
        Action action;
        {
            frg::unique_lock<FutexLock> guard{g_lock};
            action = classify_locked(sig, &handler);
        }

        if (action == Action::Handle)
            run_handler(sig, handler);
        else if (action == Action::Default)
            die_by(sig);
    }
}

int signal_self(int sig) {
    if (sig < 0 || sig > MAX_SIGNAL)
        return EINVAL;
    if (sig == 0)
        return 0;
    if (sig == SIGKILL) {
        if (vfork_child_active())
            vfork_child_exit(SIGKILL);
        return send_native(g_self_handle, ProcSignal::Kill);
    }
    deliver(bit(sig));
    return 0;
}

} // namespace

// A vfork child starts with the parent's dispositions and mask but nothing pending.
void vfork_save_signals(size_t level) {
    frg::unique_lock<FutexLock> guard{g_lock};
    for (int sig = 0; sig <= MAX_SIGNAL; sig++)
        g_parent_actions[level][sig] = g_actions[sig];
    g_parent_blocked[level] = g_blocked;
    g_parent_pending[level] = g_pending;
    g_pending = 0;
    if (level == 0) {
        g_vfork_deferred = 0;
        g_vfork_owner = this_tid();
    }
}

// Returns the signals that arrived for the parent while the child ran.
uint64_t vfork_restore_signals(size_t level) {
    frg::unique_lock<FutexLock> guard{g_lock};
    for (int sig = 0; sig <= MAX_SIGNAL; sig++)
        g_actions[sig] = g_parent_actions[level][sig];
    g_blocked = g_parent_blocked[level];
    g_pending = g_parent_pending[level];
    // back in an outer vfork child: the process's signals keep waiting
    if (level)
        return 0;
    g_vfork_owner = 0;
    uint64_t deferred = g_vfork_deferred;
    g_vfork_deferred = 0;
    return deferred;
}

void vfork_deliver_signals(uint64_t deferred) {
    deliver(deferred);
}

void capture_startup_signals(PosixStartup *out, const sigset_t *mask, const sigset_t *reset) {
    const uint64_t reset_bits = reset ? from_sigset(reset) : 0;
    frg::unique_lock<FutexLock> guard{g_lock};
    uint64_t ignored = 0;
    for (int sig = 1; sig <= MAX_SIGNAL; sig++)
        if (g_actions[sig].sa_handler == SIG_IGN)
            ignored |= bit(sig);
    out->blocked = mask ? from_sigset(mask) : g_blocked;
    out->ignored = ignored & ~reset_bits & ~UNCATCHABLE;
    out->pending = g_pending;
}

uint64_t startup_native_caught(const PosixStartup &startup) {
    // what wanted_locked() will be in the new image: handlers are gone, so blocked and ignored
    return to_native((startup.blocked | startup.ignored) & ~UNCATCHABLE);
}

void restore_startup_signals(const PosixStartup *startup, HandleID receiver) {
    frg::unique_lock<FutexLock> guard{g_lock};
    if (startup) {
        for (int sig = 1; sig <= MAX_SIGNAL; sig++) {
            if (startup->ignored & bit(sig) & ~UNCATCHABLE) {
                g_actions[sig] = {};
                g_actions[sig].sa_handler = SIG_IGN;
            }
        }
        g_blocked = startup->blocked & ~UNCATCHABLE;
        g_pending = startup->pending & g_blocked;
    }

    const uint64_t native = to_native(wanted_locked());
    if (receiver == HANDLE_NONE) {
        // spawned, or nothing was caught across the exec: claim now if anything needs it
        sync_native_locked(wanted_locked());
        return;
    }

    // Execute claimed these before our first instruction; take over its receiver.
    if (!native || set_native_mask(receiver, native)) {
        sys_close(receiver); // nothing to catch, or no way to: release the claim
        return;
    }
    if (start_signal_thread_locked(receiver))
        return; // it released the claim
    g_native_caught = native;
}

int Sysdeps<Sigaction>::operator()(int sig, const struct sigaction *action, struct sigaction *old_action) {
    if (sig <= 0 || sig > MAX_SIGNAL)
        return EINVAL;
    if (action && (sig == SIGKILL || sig == SIGSTOP))
        return EINVAL;

    ensure_handles();
    frg::unique_lock<FutexLock> guard{g_lock};
    struct sigaction previous = g_actions[sig];
    if (old_action)
        *old_action = previous;
    if (!action)
        return 0;

    g_actions[sig] = *action;
    if (int error = sync_native_locked(wanted_locked())) {
        g_actions[sig] = previous;
        return error;
    }
    if (action->sa_handler == SIG_IGN)
        g_pending &= ~bit(sig);
    return 0;
}

int Sysdeps<Sigprocmask>::operator()(int how, const sigset_t *set, sigset_t *old_set) {
    ensure_handles();
    uint64_t ready;
    {
        frg::unique_lock<FutexLock> guard{g_lock};
        // set and old_set may alias, so read set first.
        uint64_t mask = set ? from_sigset(set) : 0;
        if (old_set)
            to_sigset(g_blocked, old_set);
        if (!set)
            return 0;

        uint64_t blocked;
        switch (how) {
        case SIG_BLOCK: blocked = g_blocked | mask; break;
        case SIG_UNBLOCK: blocked = g_blocked & ~mask; break;
        case SIG_SETMASK: blocked = mask; break;
        default: return EINVAL;
        }

        uint64_t previous = g_blocked;
        g_blocked = blocked;
        if (int error = sync_native_locked(wanted_locked())) {
            g_blocked = previous;
            return error;
        }

        ready = g_pending & ~g_blocked;
        g_pending &= ~ready;
    }

    // POSIX: a newly unblocked pending signal is delivered before sigprocmask returns.
    deliver(ready);
    return 0;
}

int Sysdeps<Sigpending>::operator()(sigset_t *set) {
    frg::unique_lock<FutexLock> guard{g_lock};
    to_sigset(g_pending, set);
    return 0;
}

int Sysdeps<Tgkill>::operator()(int, int, int sig) {
    // Only raise() reaches this; per-thread delivery comes with EINTR.
    ensure_handles();
    return signal_self(sig);
}

int Sysdeps<Kill>::operator()(pid_t pid, int sig) {
    ensure_handles();
    if (sig < 0 || sig > MAX_SIGNAL)
        return EINVAL;
    if (pid == 0 || pid == Sysdeps<GetPid>{}())
        return signal_self(sig);
    if (pid < 0)
        return ENOSYS; // no process groups
    if (sig == 0)
        return signal_child(pid, nullptr);

    ProcSignal kind;
    if (!native_for(sig, &kind))
        return EINVAL; // no native meaning outside this process
    return signal_child(pid, &kind);
}

} // namespace mlibc
