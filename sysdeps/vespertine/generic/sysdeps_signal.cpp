#include "sysdeps_shared.hpp"

#include <frg/mutex.hpp>
#include <mlibc/lock.hpp>
#include <mlibc/tid.hpp>
#include <pthread.h>
#include <sys/time.h>

// POSIX signals on top of native process-control requests.
//
// SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGCHLD and SIGWINCH map onto native kinds, they're the only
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
    {SIGHUP, ProcSignal::Hangup},
    {SIGQUIT, ProcSignal::Quit},
    {SIGCHLD, ProcSignal::ChildExited},
    {SIGWINCH, ProcSignal::WindowChanged},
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
Tcb *threads;
uint64_t nextWaitId;

void link_locked(Tcb *thread) {
    if (!thread->signalRegistered) {
        thread->signalNext = threads;
        threads = thread;
        thread->signalRegistered = true;
    }
}
struct sigaction g_actions[MAX_SIGNAL + 1];
// Process-directed signals for which no application thread is eligible.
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
uint64_t parentThreadPending[VFORK_DEPTH_MAX];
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
    uint64_t mask = 0;
    for (auto *t = threads; t; t = t->signalNext)
        mask |= t->signalMask | t->savedWaitMasks;
    for (int sig = 1; sig <= MAX_SIGNAL; sig++)
        if (!is_default(g_actions[sig]))
            mask |= bit(sig);
    return mask & ~UNCATCHABLE;
}

int deliver(uint64_t signals, int tid = -1);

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
int deliver(uint64_t signals, int tid) {
    for (int sig = 1; sig <= MAX_SIGNAL; sig++) {
        if (!(signals & bit(sig)))
            continue;
        uint64_t waitId = 0;
        struct sigaction handler;
        Action action;
        {
            frg::unique_lock<FutexLock> guard{g_lock};
            if (g_vfork_owner && g_vfork_owner != this_tid() && tid < 0) {
                g_vfork_deferred |= bit(sig);
                continue;
            }
            Tcb *target = nullptr;
            for (auto *t = threads; t; t = t->signalNext) {
                if (tid >= 0) {
                    if (__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) != tid)
                        continue;
                } else if ((t->signalMask & bit(sig)) ||
                           (g_vfork_owner && t != get_current_tcb())) {
                    continue;
                }
                target = t;
                if (tid >= 0 || t->signalWaitId)
                    break;
            }
            if (!target && tid >= 0)
                return ESRCH;
            if (g_actions[sig].sa_handler == SIG_IGN)
                continue;
            if (!target) {
                g_pending |= bit(sig);
                continue;
            }
            if (target->signalMask & bit(sig)) {
                target->signalPending |= bit(sig);
                continue;
            }
            waitId = target->signalWaitId;
            action = classify_locked(sig, &handler);
        }
        if (action == Action::Handle) {
            run_handler(sig, handler);
            if (waitId) {
                frg::unique_lock<FutexLock> guard{g_lock};
                for (auto *t = threads; t; t = t->signalNext) {
                    if (t->signalWaitId != waitId)
                        continue;
                    Invocation inv{};
                    inv.tag = Invocation::Tag::Invocation_SetEvent;
                    inv.set_event.signals = Signal::USER_0;
                    __ensure(sys_invoke(t->signalWaitEvent, &inv).error == SysError::Success);
                    break;
                }
            }
        } else if (action == Action::Default)
            die_by(sig);
    }
    return 0;
}

int signal_self(int sig, int tid = -1) {
    if (sig < 0 || sig > MAX_SIGNAL)
        return EINVAL;
    if (sig == 0)
        return 0;
    if (sig == SIGKILL) {
        if (vfork_child_active())
            vfork_child_exit(SIGKILL);
        return send_native(g_self_handle, ProcSignal::Kill);
    }
    return deliver(bit(sig), tid);
}

// Handlers run on the signal thread or on the thread that raised the signal, never on an
// interrupted thread's own stack, so an alternate stack is recorded and reported but never used.
thread_local stack_t t_altstack = {nullptr, SS_DISABLE, 0};

// ITIMER_REAL: a thread that waits for the deadline and raises SIGALRM in this process.
// Like raise(), the handler runs on that thread. Re-arming sets the wake event so the
// thread rereads the deadline.
constexpr uint32_t TIMER_WAKE = Signal::USER_0;

struct RealTimer {
    FutexLock lock;
    size_t deadline_ns = 0; // 0: disarmed
    size_t interval_ns = 0;
    HandleID wake = 0;
    bool started = false;
};

RealTimer g_timer;

size_t timeval_ns(const struct timeval &tv) {
    return static_cast<size_t>(tv.tv_sec) * 1000000000 + static_cast<size_t>(tv.tv_usec) * 1000;
}

struct timeval ns_timeval(size_t ns) {
    struct timeval tv{};
    tv.tv_sec = static_cast<time_t>(ns / 1000000000);
    tv.tv_usec = static_cast<suseconds_t>(ns % 1000000000 / 1000);
    return tv;
}

int set_timer_wake(Signal signals) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_SetEvent;
    inv.set_event.signals = signals;
    return map_error(sys_invoke(g_timer.wake, &inv).error);
}

void *timer_thread(void *) {
    for (;;) {
        size_t deadline;
        {
            frg::unique_lock<FutexLock> guard{g_timer.lock};
            set_timer_wake(0);
            deadline = g_timer.deadline_ns;
        }
        // returns at the deadline or when re-armed; a timeout result needs no handling,
        // the clock check below decides
        WaitItem item{g_timer.wake, TIMER_WAKE, 0};
        wait_poll_handles(&item, 1, deadline != 0, deadline);

        size_t now = 0;
        if (local_monotonic_ns(&now))
            continue;
        bool fire = false;
        {
            frg::unique_lock<FutexLock> guard{g_timer.lock};
            if (g_timer.deadline_ns && now >= g_timer.deadline_ns) {
                fire = true;
                g_timer.deadline_ns = g_timer.interval_ns ? now + g_timer.interval_ns : 0;
            }
        }
        if (fire)
            deliver(bit(SIGALRM));
    }
}

// Called with g_timer.lock held. The event and thread exist only once a timer is set.
int start_timer_locked() {
    if (g_timer.started)
        return 0;
    if (!g_timer.wake) {
        Invocation inv{};
        inv.tag = Invocation::Tag::Invocation_Local;
        inv.local._0.tag = LocalOp::Tag::LocalOp_CreateEvent;
        SyscallResult result = sys_invoke(HANDLE_LOCAL, &inv);
        if (result.error != SysError::Success)
            return map_error(result.error);
        g_timer.wake = static_cast<HandleID>(result.value);
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t thread;
    int error = pthread_create(&thread, &attr, timer_thread, nullptr);
    pthread_attr_destroy(&attr);
    if (error)
        return error;
    g_timer.started = true;
    return 0;
}

void timer_value_locked(size_t now, struct itimerval *out) {
    size_t left = g_timer.deadline_ns > now ? g_timer.deadline_ns - now : 0;
    // an armed timer that is due but not yet fired reports the smallest nonzero value
    if (g_timer.deadline_ns && !left)
        left = 1000;
    out->it_value = ns_timeval(left);
    out->it_interval = ns_timeval(g_timer.interval_ns);
}

bool valid_timeval(const struct timeval &tv) {
    return tv.tv_sec >= 0 && tv.tv_usec >= 0 && tv.tv_usec < 1000000;
}

} // namespace

void register_signal_thread(Tcb *child, void *entry) {
    // Receiver creation already holds g_lock. Internal workers are never targets.
    if (entry == reinterpret_cast<void *>(signal_thread) || entry == reinterpret_cast<void *>(timer_thread))
        return;
    frg::unique_lock<FutexLock> guard{g_lock};
    auto *parent = get_current_tcb();
    link_locked(parent);
    child->signalMask = parent->signalMask;
    link_locked(child);
}

void unregister_signal_thread(Tcb *thread) {
    frg::unique_lock<FutexLock> guard{g_lock};
    for (auto **p = &threads; *p; p = &(*p)->signalNext) {
        if (*p == thread) {
            *p = thread->signalNext;
            thread->signalRegistered = false;
            if (thread->signalWaitEvent)
                sys_close(thread->signalWaitEvent);
            sync_native_locked(wanted_locked());
            break;
        }
    }
}

// A vfork child starts with the parent's dispositions and mask but nothing pending.
void vfork_save_signals(size_t level) {
    frg::unique_lock<FutexLock> guard{g_lock};
    for (int sig = 0; sig <= MAX_SIGNAL; sig++)
        g_parent_actions[level][sig] = g_actions[sig];
    g_parent_blocked[level] = get_current_tcb()->signalMask;
    parentThreadPending[level] = get_current_tcb()->signalPending;
    get_current_tcb()->signalPending = 0;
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
    get_current_tcb()->signalMask = g_parent_blocked[level];
    g_pending = g_parent_pending[level];
    get_current_tcb()->signalPending = parentThreadPending[level];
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
    out->blocked = mask ? from_sigset(mask) : get_current_tcb()->signalMask;
    out->ignored = ignored & ~reset_bits & ~UNCATCHABLE;
    out->pending = g_pending | get_current_tcb()->signalPending;
}

uint64_t startup_native_caught(const PosixStartup &startup) {
    // what wanted_locked() will be in the new image: handlers are gone, so blocked and ignored
    return to_native((startup.blocked | startup.ignored) & ~UNCATCHABLE);
}

void restore_startup_signals(const PosixStartup *startup, HandleID receiver) {
    frg::unique_lock<FutexLock> guard{g_lock};
    link_locked(get_current_tcb());
    if (startup) {
        for (int sig = 1; sig <= MAX_SIGNAL; sig++) {
            if (startup->ignored & bit(sig) & ~UNCATCHABLE) {
                g_actions[sig] = {};
                g_actions[sig].sa_handler = SIG_IGN;
            }
        }
        get_current_tcb()->signalMask = startup->blocked & ~UNCATCHABLE;
        g_pending = startup->pending & get_current_tcb()->signalMask;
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
    if (action->sa_handler == SIG_IGN) {
        g_pending &= ~bit(sig);
        for (auto *t = threads; t; t = t->signalNext)
            t->signalPending &= ~bit(sig);
    }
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
            to_sigset(get_current_tcb()->signalMask, old_set);
        if (!set)
            return 0;

        uint64_t blocked;
        switch (how) {
        case SIG_BLOCK: blocked = get_current_tcb()->signalMask | mask; break;
        case SIG_UNBLOCK: blocked = get_current_tcb()->signalMask & ~mask; break;
        case SIG_SETMASK: blocked = mask; break;
        default: return EINVAL;
        }

        uint64_t previous = get_current_tcb()->signalMask;
        get_current_tcb()->signalMask = blocked;
        if (int error = sync_native_locked(wanted_locked())) {
            get_current_tcb()->signalMask = previous;
            return error;
        }

        ready = (g_pending | get_current_tcb()->signalPending) & ~get_current_tcb()->signalMask;
        g_pending &= ~ready;
        get_current_tcb()->signalPending &= ~ready;
    }

    // POSIX: a newly unblocked pending signal is delivered before sigprocmask returns.
    deliver(ready, this_tid());
    return 0;
}

int begin_signal_wait(SignalWait &w, const sigset_t *mask) {
    ensure_handles();
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Local;
    inv.local._0.tag = LocalOp::Tag::LocalOp_CreateEvent;
    auto result = sys_invoke(HANDLE_LOCAL, &inv);
    if (result.error != SysError::Success)
        return map_error(result.error);
    w.event = static_cast<HandleID>(result.value);
    uint64_t ready;
    {
        frg::unique_lock<FutexLock> guard{g_lock};
        auto *t = get_current_tcb();
        w.previousMask = t->signalMask;
        w.previousSavedMasks = t->savedWaitMasks;
        t->savedWaitMasks |= w.previousMask;
        if (mask)
            t->signalMask = from_sigset(mask);
        if (int error = sync_native_locked(wanted_locked())) {
            t->signalMask = w.previousMask;
            t->savedWaitMasks = w.previousSavedMasks;
            sys_close(w.event);
            return error;
        }
        w.previousWait = t->signalWaitId;
        w.previousEvent = t->signalWaitEvent;
        t->signalWaitId = ++nextWaitId;
        t->signalWaitEvent = w.event;
        ready = (g_pending | t->signalPending) & ~t->signalMask;
        g_pending &= ~ready;
        t->signalPending &= ~ready;
    }
    deliver(ready, this_tid());
    return 0;
}

void end_signal_wait(SignalWait &w) {
    uint64_t ready;
    {
        frg::unique_lock<FutexLock> guard{g_lock};
        auto *t = get_current_tcb();
        t->signalWaitEvent = w.previousEvent;
        t->savedWaitMasks = w.previousSavedMasks;
        t->signalWaitId = w.previousWait;
        t->signalMask = w.previousMask;
        // The old mask stayed in the native claim while waiting. If narrowing
        // the claim fails, the receiver can still dispatch its safe superset.
        sync_native_locked(wanted_locked());
        ready = (g_pending | t->signalPending) & ~t->signalMask;
        g_pending &= ~ready;
        t->signalPending &= ~ready;
    }
    sys_close(w.event);
    deliver(ready, this_tid());
}

int Sysdeps<Sigsuspend>::operator()(const sigset_t *mask) {
    if (!mask)
        return EFAULT;
    int unused;
    return Sysdeps<Ppoll>()(nullptr, 0, nullptr, mask, &unused);
}

int Sysdeps<Pause>::operator()() {
    int unused;
    return Sysdeps<Ppoll>()(nullptr, 0, nullptr, nullptr, &unused);
}

int Sysdeps<Sigpending>::operator()(sigset_t *set) {
    frg::unique_lock<FutexLock> guard{g_lock};
    to_sigset(g_pending | get_current_tcb()->signalPending, set);
    return 0;
}

int Sysdeps<Tgkill>::operator()(int pid, int tid, int sig) {
    ensure_handles();
    if (pid != Sysdeps<GetPid>{}() || tid <= 0)
        return ESRCH;
    {
        frg::unique_lock<FutexLock> guard{g_lock};
        auto *t = threads;
        while (t && __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) != tid)
            t = t->signalNext;
        if (!t)
            return ESRCH;
    }
    return signal_self(sig, tid);
}

int Sysdeps<Kill>::operator()(pid_t pid, int sig) {
    ensure_handles();
    if (sig < 0 || sig > MAX_SIGNAL)
        return EINVAL;
    if (pid == 0 || pid < -1) {
        const pid_t pgid = pid == 0 ? 0 : -pid;
        if (sig == 0)
            return signal_group(pgid, nullptr);
        ProcSignal kind;
        if (native_for(sig, &kind))
            return signal_group(pgid, &kind);
        // no native meaning outside this process: only we can get it
        return pid == 0 ? signal_self(sig) : EINVAL;
    }
    if (pid == Sysdeps<GetPid>{}())
        return signal_self(sig);
    if (pid < 0)
        return ENOSYS; // kill(-1): there's no way to reach every process
    if (sig == 0)
        return signal_child(pid, nullptr);

    ProcSignal kind;
    if (!native_for(sig, &kind))
        return EINVAL; // no native meaning outside this process
    return signal_child(pid, &kind);
}

int Sysdeps<Sigaltstack>::operator()(const stack_t *ss, stack_t *oss) {
    stack_t previous = t_altstack;
    if (ss) {
        if (ss->ss_flags & ~SS_DISABLE)
            return EINVAL;
        if (ss->ss_flags & SS_DISABLE) {
            t_altstack = {nullptr, SS_DISABLE, 0};
        } else {
            if (ss->ss_size < MINSIGSTKSZ)
                return ENOMEM;
            t_altstack = *ss;
            t_altstack.ss_flags = 0;
        }
    }
    if (oss)
        *oss = previous;
    return 0;
}

int Sysdeps<GetItimer>::operator()(int which, struct itimerval *curr_value) {
    if (which != ITIMER_REAL)
        return EINVAL; // no per-process CPU time accounting for ITIMER_VIRTUAL or ITIMER_PROF
    size_t now = 0;
    if (int error = local_monotonic_ns(&now))
        return error;
    frg::unique_lock<FutexLock> guard{g_timer.lock};
    timer_value_locked(now, curr_value);
    return 0;
}

int Sysdeps<SetItimer>::operator()(int which, const struct itimerval *new_value, struct itimerval *old_value) {
    if (which != ITIMER_REAL)
        return EINVAL;
    if (!valid_timeval(new_value->it_value) || !valid_timeval(new_value->it_interval))
        return EINVAL;

    size_t now = 0;
    if (int error = local_monotonic_ns(&now))
        return error;
    frg::unique_lock<FutexLock> guard{g_timer.lock};
    if (int error = start_timer_locked())
        return error;
    if (old_value)
        timer_value_locked(now, old_value);
    const size_t value = timeval_ns(new_value->it_value);
    g_timer.deadline_ns = value ? now + value : 0;
    g_timer.interval_ns = value ? timeval_ns(new_value->it_interval) : 0;
    return set_timer_wake(TIMER_WAKE);
}

} // namespace mlibc
