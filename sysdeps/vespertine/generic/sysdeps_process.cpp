#include "sysdeps_shared.hpp"
#include <mlibc/tid.hpp>

#ifndef MLIBC_BUILDING_RTLD
#include <mlibc/lock.hpp>
#include <mlibc/spawn-types.hpp>
#include <spawn.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include "vespertine/vespertine.h"

static_assert(sizeof(vespertine_launch_grant) == 24);
static_assert(sizeof(vespertine_launch) == 168);
#endif

namespace mlibc {

namespace {

int proc_info(HandleID process, ProcInfo *info) {
    return map_error(sys_describe(process, View_Process, info, sizeof(*info)).error);
}

} // namespace

static ProcInfo self_info() {
    ensure_handles();
    ProcInfo info{};
    __ensure(!proc_info(g_self_handle, &info));
    return info;
}

pid_t Sysdeps<GetPid>::operator()() {
    return self_info().pid;
}

uid_t Sysdeps<GetUid>::operator()() {
    return self_info().user;
}

uid_t Sysdeps<GetEuid>::operator()() {
    return self_info().user;
}

gid_t Sysdeps<GetGid>::operator()() {
    ensure_handles();
    return 0;
}

gid_t Sysdeps<GetEgid>::operator()() {
    ensure_handles();
    return 0;
}

// One identity per process: the real, effective and saved IDs are the same.
int Sysdeps<GetResuid>::operator()(uid_t *ruid, uid_t *euid, uid_t *suid) {
    *ruid = *euid = *suid = Sysdeps<GetUid>()();
    return 0;
}

int Sysdeps<GetResgid>::operator()(gid_t *rgid, gid_t *egid, gid_t *sgid) {
    *rgid = *egid = *sgid = Sysdeps<GetGid>()();
    return 0;
}

// The kernel's thread ID for threads mlibc spawned. The main thread has no thread handle to
// ask, so it keeps this_tid()'s placeholder of 1, as the futex locks already do. IDs are
// unique within the process, which is what callers of gettid() rely on.
pid_t Sysdeps<GetTid>::operator()() {
    return static_cast<pid_t>(this_tid());
}


#ifndef MLIBC_BUILDING_RTLD

namespace {

// From the startup blob. 0 when we weren't started by mlibc (Dawn launches, for one).
pid_t parent_pid;

} // namespace

pid_t Sysdeps<GetPpid>::operator()() {
    // a vfork child's parent is the process it runs in
    if (vfork_child_active())
        return self_info().pid;
    return parent_pid;
}

// Dawn creates children suspended. Keep the process handle for waitpid and kill.
// Only an in-place exec invokes the kernel image replacement operation directly.

namespace {

constexpr size_t MAX_CHILDREN = 64;
constexpr int MAX_CHILD_FDS = 256;
constexpr size_t PHDR_SIZE = 56;
constexpr size_t MAX_PHDRS = 64;

struct Child {
    pid_t pid;
    // HandleID_NONE for a vfork child that ended before it became a process
    HandleID handle;
    // that child's wait status
    int status;
    // its process group as we last set it, 0 when unknown
    pid_t pgid;
};

// children not yet reaped by waitpid
Child children[MAX_CHILDREN];
size_t child_count;
FutexLock children_lock;

// pids for vfork children that never became processes, well clear of real ones
constexpr pid_t FIRST_FINISHED_PID = 0x40000000;
pid_t next_finished_pid = FIRST_FINISHED_PID;

// Process groups are TaskGroups, and a pgid is the pid of the group's first member.
// Our own group is in the init package's slot, wherever setpgid moves us. Groups we
// created are kept here, so a pgid can be turned back into a handle; a group we never
// held a handle to can't be named. Taken before children_lock.
struct Group {
    pid_t pgid;
    HandleID handle;
};

constexpr size_t MAX_GROUPS = 32;
Group groups[MAX_GROUPS];
size_t group_count;
FutexLock groups_lock;

// what the terminal's foreground group is as far as this process knows; 0 is our own
pid_t tty_pgrp;

// by vfork level: the group the child asked for, 0 for a new one, -1 for ours
pid_t pending_pgids[VFORK_DEPTH_MAX];

HandleID own_group() {
    return g_init_pkg ? g_init_pkg->task_group_handle : HandleID_NONE;
}

int group_info(HandleID group, TaskGroupInfo *info) {
    return map_error(sys_describe(group, View_TaskGroup, info, sizeof(*info)).error);
}

pid_t own_pgid() {
    TaskGroupInfo info{};
    const HandleID group = own_group();
    if (group == HandleID_NONE || group_info(group, &info) || !info.leader)
        return self_info().pid;
    return static_cast<pid_t>(info.leader);
}

int create_group(HandleID *group) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Local;
    inv.local._0.tag = LocalOp::Tag::LocalOp_CreateTaskGroup;
    SyscallResult result = sys_invoke(HandleID_LOCAL, &inv);
    if (result.error != SysError_Success)
        return map_error(result.error);
    *group = result.value;
    return 0;
}

int assign_group(HandleID group, HandleID process) {
    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_TaskGroup;
    inv.task_group._0.tag = TaskGroupOp::Tag::TaskGroupOp_Assign;
    inv.task_group._0.assign.process = process;
    return map_error(sys_invoke(group, &inv).error);
}

void forget_group_locked(size_t index) {
    sys_close(groups[index].handle);
    groups[index] = groups[--group_count];
}

// A group closes for good once its last member leaves, and only then has no members:
// we keep a group only after it has one.
bool group_closed(HandleID group) {
    TaskGroupInfo info{};
    return group_info(group, &info) || !info.members;
}

int find_group_locked(pid_t pgid, HandleID *group) {
    if (own_group() != HandleID_NONE && own_pgid() == pgid) {
        *group = own_group();
        return 0;
    }
    for (size_t i = 0; i < group_count; i++) {
        if (groups[i].pgid != pgid)
            continue;
        if (group_closed(groups[i].handle)) {
            forget_group_locked(i);
            return ESRCH;
        }
        *group = groups[i].handle;
        return 0;
    }
    return ESRCH;
}

// Takes the handle. With no room even after dropping closed groups, the group still
// works, but nothing here can name it again.
void remember_group_locked(pid_t pgid, HandleID group) {
    if (group_count == MAX_GROUPS) {
        for (size_t i = group_count; i-- > 0;) {
            if (group_closed(groups[i].handle))
                forget_group_locked(i);
        }
    }
    if (group_count == MAX_GROUPS) {
        sys_close(group);
        return;
    }
    groups[group_count++] = {pgid, group};
}

struct GroupChoice {
    HandleID handle;
    pid_t pgid;
    // created for this spawn: the child leads it
    bool fresh;
};

// pgid -1 is our own group, 0 a new one the child leads, anything else an existing one
int choose_group_locked(pid_t pgid, GroupChoice *out) {
    *out = {own_group(), 0, false};
    if (pgid < 0) {
        out->pgid = own_pgid();
        return 0;
    }
    if (pgid == 0) {
        out->fresh = true;
        return create_group(&out->handle);
    }
    out->pgid = pgid;
    return find_group_locked(pgid, &out->handle) ? EPERM : 0;
}

// spawn_native's working state is static, too big for small thread stacks
FutexLock spawn_lock;

struct ChildFd {
    bool set;
    FdView view;
};

ChildFd child_fds[MAX_CHILD_FDS];
int opened_fds[MAX_CHILD_FDS];
uint8_t adapter_data[4096];
vespertine_launch_grant offers[MAX_CHILD_FDS - 3 + 2];
// execve also needs the existing children and startup capabilities.
GrantRequest grants[SPAWN_GRANTS_MAX];

GrantRequest inherit_grant(const CapabilityGrant &grant) {
    return {grant.id, grant.rights, grant.descendant_rights, GrantMode_Inherit,
            Delegation_Inheritable, {}, grant.capability};
}

static_assert(MAX_CHILD_FDS - 3 + MAX_CHILDREN + 1 <= SPAWN_GRANTS_MAX);
static_assert(MAX_CHILDREN <= POSIX_STARTUP_FINISHED_MAX);
static_assert(CAP_CHILD_BASE + MAX_CHILDREN <= CAP_CHILD_END);
PosixStartup startup_blob;
unsigned char phdr_table[PHDR_SIZE * MAX_PHDRS];

int read_at(HandleID file, size_t offset, void *buffer, size_t len) {
    SyscallResult result = sys_read(file, offset, buffer, len);
    if (result.error != SysError_Success)
        return map_error(result.error);
    return result.value == len ? 0 : ENOEXEC;
}

// The image's PT_INTERP, or an empty string for a static image.
int interpreter_of(HandleID image, char *path, size_t size) {
    unsigned char header[64];
    if (int error = read_at(image, 0, header, sizeof header))
        return error;
    if (memcmp(header, "\x7f" "ELF", 4) || header[4] != 2 || header[5] != 1)
        return ENOEXEC;

    uint64_t phoff;
    uint16_t phentsize, phnum;
    memcpy(&phoff, header + 0x20, sizeof phoff);
    memcpy(&phentsize, header + 0x36, sizeof phentsize);
    memcpy(&phnum, header + 0x38, sizeof phnum);
    if (phentsize != PHDR_SIZE || phnum > MAX_PHDRS)
        return ENOEXEC;
    if (int error = read_at(image, phoff, phdr_table, PHDR_SIZE * phnum))
        return error;

    path[0] = 0;
    for (uint16_t i = 0; i < phnum; i++) {
        const unsigned char *ph = phdr_table + PHDR_SIZE * i;
        uint32_t type;
        memcpy(&type, ph, sizeof type);
        if (type != 3) // PT_INTERP
            continue;
        uint64_t offset, len;
        memcpy(&offset, ph + 0x08, sizeof offset);
        memcpy(&len, ph + 0x20, sizeof len);
        if (!len || len >= size)
            return ENOEXEC;
        if (int error = read_at(image, offset, path, len))
            return error;
        path[len] = 0;
        break;
    }
    return 0;
}

// Bytes the strings take with their NULs, and how many there are.
size_t measure(char *const list[], size_t *count) {
    size_t bytes = 0, n = 0;
    for (; list && list[n]; n++)
        bytes += strlen(list[n]) + 1;
    *count = n;
    return bytes;
}

// NUL-terminated strings, back to back. Returns the end.
char *pack(char *const list[], char *out) {
    for (size_t i = 0; list && list[i]; i++) {
        const size_t len = strlen(list[i]) + 1;
        memcpy(out, list[i], len);
        out += len;
    }
    return out;
}

// The child's AT_EXECFN: the path we opened, made absolute against our cwd, which is
// valid in the child because it shares our view. Left empty if that fails; it is a hint.
void exec_path_of(const char *found, char *out, size_t size) {
    out[0] = '\0';
    size_t len = strlen(found);
    if (found[0] == '/') {
        if (len < size)
            memcpy(out, found, len + 1);
        return;
    }
    while (found[0] == '.' && found[1] == '/') {
        found += 2;
        len -= 2;
    }
    if (Sysdeps<GetCwd>{}(out, size)) {
        out[0] = '\0';
        return;
    }
    size_t cwd_len = strlen(out);
    const bool slash = cwd_len && out[cwd_len - 1] == '/';
    if (cwd_len + !slash + len >= size) {
        out[0] = '\0';
        return;
    }
    if (!slash)
        out[cwd_len++] = '/';
    memcpy(out + cwd_len, found, len + 1);
}

// posix_spawnp searches the caller's PATH, and only for a name without a slash.
// exec_path gets the path that matched, for AT_EXECFN.
int find_executable(const char *path, bool search, HandleID cwd, HandleID *image, char *exec_path, size_t exec_path_size) {
    const AccessRights rights = AccessRights_READ | AccessRights_EXECUTE;
    if (!search || strchr(path, '/')) {
        int error = resolve_path_from(path, cwd, rights, image);
        if (!error && exec_path)
            exec_path_of(path, exec_path, exec_path_size);
        return error;
    }

    const char *dirs = getenv("PATH");
    if (!dirs || !*dirs)
        return ENOENT;

    // like execvp: a directory we couldn't search beats "not found"
    int last = ENOENT;
    char candidate[EXEC_PATH_MAX + 1];
    while (true) {
        const char *end = strchrnul(dirs, ':');
        const size_t len = end - dirs;
        // an empty entry means the current directory
        const char *dir = len ? dirs : ".";
        const size_t dir_len = len ? len : 1;
        if (dir_len + 1 + strlen(path) < sizeof candidate) {
            memcpy(candidate, dir, dir_len);
            candidate[dir_len] = '/';
            strcpy(candidate + dir_len + 1, path);
            int error = resolve_path_from(candidate, cwd, rights, image);
            if (!error) {
                if (exec_path)
                    exec_path_of(candidate, exec_path, exec_path_size);
                return 0;
            }
            if (error != ENOENT && error != ENOTDIR)
                last = error;
        }
        if (!*end)
            return last;
        dirs = end + 1;
    }
}

AccessRights fd_rights(const FdView &view) {
    if (view.pipeline_input)
        return AccessRights_READ;
    if (view.pipeline_output)
        return AccessRights_WRITE;
    switch (view.status_flags & O_ACCMODE) {
    case O_WRONLY: return AccessRights_WRITE;
    case O_RDWR: return AccessRights_READ | AccessRights_WRITE;
    default: return AccessRights_READ;
    }
}

// The POSIX view of a native termination record.
int posix_signal_of(uint32_t kind) {
    switch (static_cast<ProcSignal>(kind)) {
    case ProcSignal_Interrupt: return SIGINT;
    case ProcSignal_Terminate: return SIGTERM;
    case ProcSignal_Hangup: return SIGHUP;
    case ProcSignal_Quit: return SIGQUIT;
    case ProcSignal_ChildExited: return SIGCHLD;
    case ProcSignal_WindowChanged: return SIGWINCH;
    default: return SIGKILL;
    }
}

int posix_signal_of_fault(uint32_t fault) {
    return fault == PROC_FAULT_INVALID_OPCODE ? SIGILL : SIGSEGV;
}

int encode_status(const ProcInfo &info) {
    switch (info.term_reason) {
    case ProcTermReason_Exited:
        return (info.term_code & 0xff) << 8;
    case ProcTermReason_TerminatedBySignal:
        return posix_signal_of(info.term_code);
    case ProcTermReason_Aborted:
        // mlibc aborts with the POSIX signal it died of; other runtimes pass 0.
        return info.term_code > 0 && info.term_code < _NSIG ? info.term_code : SIGABRT;
    case ProcTermReason_Faulted:
        return posix_signal_of_fault(info.term_code);
    default:
        return SIGKILL;
    }
}

int open_child_cwd(HandleID from, const char *path, size_t len, HandleID *cwd) {
    SyscallResult result = sys_open_any(g_root_handle, from, path, len, ACCEPT_DIRECTORY,
            AccessRights{0}, AccessRights{0}, AccessRights_TRAVERSE, AccessRights{0});
    if (result.error != SysError_Success)
        return map_error(result.error);
    *cwd = result.value;
    return 0;
}

// From the model in child_fds: the three standard channels, and a grant in grants for
// every other fd. Standard channels must be pipelines or regular files.
int collect_fds(HandleID stdio[3], size_t *grant_count) {
    for (int fd = 0; fd < 3; fd++) {
        stdio[fd] = HandleID_NONE;
        if (!child_fds[fd].set)
            continue;
        const FdView &view = child_fds[fd].view;
        const bool pipeline = fd == 0 ? view.pipeline_input : view.pipeline_output;
        struct stat st{};
        if (!pipeline && (stat_handle(view.handle, &st) || !is_plain_file(st)))
            return ENOTSUP;
        stdio[fd] = view.handle;
    }

    size_t count = 0;
    for (int fd = 3; fd < MAX_CHILD_FDS; fd++) {
        if (!child_fds[fd].set)
            continue;
        const FdView &view = child_fds[fd].view;
        const size_t kind = view.pipeline_input ? FD_PIPELINE_INPUT
                          : view.pipeline_output ? FD_PIPELINE_OUTPUT
                          : FD_PLAIN;
        grants[count++] = inherit_grant({view.handle, fd_rights(view), AccessRights(0), CAP_FD_BASE + (kind << 12) + fd});
    }
    *grant_count = count;
    return 0;
}

// argv then envp as one buffer of NUL-terminated strings (freed by the caller).
int pack_strings(char *const argv[], char *const envp[], char **strings, size_t *args_len, size_t *env_len) {
    // like Linux, every string's pointer counts against the limit too
    size_t argc, envc;
    *args_len = measure(argv, &argc);
    *env_len = measure(envp, &envc);
    if (*args_len + *env_len + (argc + envc) * sizeof(char *) > SPAWN_ARGS_MAX)
        return E2BIG;
    // +1 so it is never empty
    *strings = static_cast<char *>(malloc(*args_len + *env_len + 1));
    if (!*strings)
        return ENOMEM;
    pack(envp, pack(argv, *strings));
    return 0;
}

// The executable and, for a dynamic one, its interpreter. Both stay HandleID_NONE or 0 when
// they aren't opened.
int open_image(const char *path, bool search, HandleID *image, HandleID *interpreter,
               char *exec_path, size_t exec_path_size) {
    char interpreter_path[256];
    if (int error = find_executable(path, search, g_cwd_handle, image, exec_path, exec_path_size))
        return error;
    if (int error = interpreter_of(*image, interpreter_path, sizeof interpreter_path))
        return error;
    if (!interpreter_path[0])
        return 0;
    return resolve_path(interpreter_path, AccessRights_READ | AccessRights_EXECUTE, interpreter);
}

// Bytes of startup_blob in use.
size_t startup_size() {
    return offsetof(PosixStartup, finished) + startup_blob.finished_count * sizeof startup_blob.finished[0];
}

void begin_startup_blob() {
    memset(&startup_blob, 0, sizeof startup_blob);
    startup_blob.magic = POSIX_STARTUP_MAGIC;
    startup_blob.version = POSIX_STARTUP_VERSION;
    startup_blob.umask = g_umask;
}

// Called with groups_lock held. Register before resuming, and roll back while
// children_lock still protects the entry if the resume fails.
int adopt_child(HandleID process, GroupChoice &group, pid_t *pid) {
    ProcInfo info{};
    int error = proc_info(process, &info);
    if (!error) {
        auto child = static_cast<pid_t>(info.pid);
        if (group.fresh)
            group.pgid = child;
        children_lock.lock();
        if (child_count < MAX_CHILDREN) {
            children[child_count++] = {child, process, 0, group.pgid};
            Invocation resume{};
            resume.tag = Invocation::Tag::Invocation_Proc;
            resume.proc._0.tag = ProcOp::Tag::ProcOp_ResumeAsChild;
            error = map_error(sys_invoke(process, &resume).error);
            if (error)
                --child_count;
            else
                *pid = child;
        } else {
            error = EAGAIN;
        }
        children_lock.unlock();
    }
    if (error) {
        sys_terminate(process, 0);
        sys_close(process);
    } else if (group.fresh) {
        remember_group_locked(group.pgid, group.handle);
    }
    return error;
}

// File actions operate on a private model. CLOEXEC takes effect afterwards.
int spawn_locked(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                 const posix_spawnattr_t *attrs, char *const argv[], char *const envp[], bool search,
                 pid_t pgid) {
    const HandleID launcher = find_capability(CAP_LAUNCHER_CONNECT);
    if (!g_init_pkg || !launcher || launcher == HandleID_NONE)
        return EPERM;

    // The child inherits our mask and ignored signals through the startup blob.
    const sigset_t *mask = nullptr;
    const sigset_t *reset = nullptr;
    if (const auto *attr = __mlibc_spawnattr::from(attrs)) {
        // No scheduling classes here, and a session is just a new process group.
        // POSIX_SPAWN_RESETIDS holds trivially: effective ids always equal real ones.
        constexpr int unsupported = POSIX_SPAWN_SETSCHEDPARAM | POSIX_SPAWN_SETSCHEDULER;
        if (attr->__flags & unsupported)
            return ENOTSUP;
        if (attr->__flags & POSIX_SPAWN_SETSID) {
            pgid = 0;
        } else if (attr->__flags & POSIX_SPAWN_SETPGROUP) {
            if (attr->__pgrp < 0)
                return EINVAL;
            pgid = attr->__pgrp;
        }
        if (attr->__flags & POSIX_SPAWN_SETSIGMASK)
            mask = &attr->__mask;
        if (attr->__flags & POSIX_SPAWN_SETSIGDEF)
            reset = &attr->__def;
    }
    begin_startup_blob();
    capture_startup_signals(&startup_blob, mask, reset);
    // a new process starts with nothing pending
    startup_blob.pending = 0;
    // in a vfork child too: the process running it is the one that will wait
    startup_blob.parent = self_info().pid;

    for (int fd = 0; fd < MAX_CHILD_FDS; fd++)
        child_fds[fd].set = describe_fd(fd, &child_fds[fd].view);

    size_t opened_count = 0;
    HandleID cwd = HandleID_NONE;
    HandleID image = HandleID_NONE;
    auto release = [&] {
        for (size_t i = 0; i < opened_count; i++)
            close_fd_slot(opened_fds[i]);
        if (cwd != HandleID_NONE)
            sys_close(cwd);
        if (image && image != HandleID_NONE)
            sys_close(image);
    };

    int error = 0;
    if (const auto *fa = __mlibc_spawn_file_actions::from(actions)) {
        for (const auto &op : fa->ops) {
            if (op.fd < 0 || op.fd >= MAX_CHILD_FDS) {
                error = EBADF;
                break;
            }
            ChildFd &target = child_fds[op.fd];
            switch (op.cmd) {
            case FDOP_CLOSE:
                // closing an fd that isn't open is not an error
                target.set = false;
                break;
            case FDOP_DUP2:
                if (op.srcfd < 0 || op.srcfd >= MAX_CHILD_FDS || !child_fds[op.srcfd].set) {
                    error = EBADF;
                    break;
                }
                // dup2 onto itself only clears FD_CLOEXEC, which the child never sees anyway
                target = child_fds[op.srcfd];
                target.view.cloexec = false;
                break;
            case FDOP_OPEN: {
                // a relative path after a chdir action is relative to the child's cwd
                if (cwd != HandleID_NONE && op.path.data()[0] != '/') {
                    error = ENOTSUP;
                    break;
                }
                if (opened_count == MAX_CHILD_FDS) {
                    error = EMFILE;
                    break;
                }
                int fd;
                if ((error = Sysdeps<Open>{}(op.path.data(), op.oflag | O_CLOEXEC, op.mode, &fd)))
                    break;
                opened_fds[opened_count++] = fd;
                target.set = describe_fd(fd, &target.view);
                target.view.cloexec = false;
                break;
            }
            case FDOP_CHDIR: {
                HandleID next;
                if ((error = open_child_cwd(cwd != HandleID_NONE ? cwd : g_cwd_handle, op.path.data(), op.path.size(), &next)))
                    break;
                if (cwd != HandleID_NONE)
                    sys_close(cwd);
                cwd = next;
                break;
            }
            default:
                // FDOP_FCHDIR: no fchdir here
                error = ENOTSUP;
            }
            if (error)
                break;
        }
    }
    if (error) {
        release();
        return error;
    }

    // the actions ran with close-on-exec fds still open; now the exec closes them
    for (int fd = 0; fd < MAX_CHILD_FDS; fd++) {
        if (child_fds[fd].set && child_fds[fd].view.cloexec)
            child_fds[fd].set = false;
    }

    const HandleID start = cwd == HandleID_NONE ? g_cwd_handle : cwd;
    HandleID stdio[3];
    size_t count = 0;
    if ((error = collect_fds(stdio, &count)) ||
        (error = find_executable(path, search, start, &image, nullptr, 0))) {
        release();
        return error;
    }

    for (size_t i = 0; i < count; ++i)
        offers[i] = {grants[i].id, grants[i].capability, grants[i].rights.bits};
    for (CapabilityID tag : {CAP_APP_TERM_REQUEST, CAP_APP_TERM_REPLY}) {
        if (HandleID id = find_capability(tag); id && id != HandleID_NONE) {
            const uint8_t rights = (tag == CAP_APP_TERM_REQUEST ? AccessRights_WRITE : AccessRights_READ).bits;
            offers[count++] = {id, tag, rights};
        }
    }

    // Posixer mode 1 requests a replacement, including an explicitly empty env.
    adapter_data[0] = 1;
    size_t bytes = 1;
    for (size_t i = 0; envp && envp[i]; ++i) {
        const char *entry = envp[i];
        const size_t available = sizeof(adapter_data) - bytes;
        const size_t len = strnlen(entry, available);
        if (len == available) {
            release();
            return E2BIG;
        }
        memcpy(adapter_data + bytes, entry, len + 1);
        bytes += len + 1;
    }

    const char *slash = strrchr(path, '/');
    const bool initial = start == VESPERTINE_HANDLE_CWD;
    vespertine_launch req{};
    req.launcher = launcher;
    req.executable = image;
    req.name = slash ? slash + 1 : path;
    req.invocation_name = argv ? argv[0] : nullptr;
    if (req.invocation_name) {
        req.arguments = argv + 1;
        while (req.arguments[req.argument_count])
            ++req.argument_count;
    }
    req.root = g_root_handle;
    req.root_rights = g_init_pkg->root_rights.bits;
    req.root_below = g_init_pkg->root_descendant_rights.bits;
    req.cwd = start;
    req.cwd_rights = initial ? g_init_pkg->cwd_rights.bits : AccessRights_TRAVERSE.bits;
    req.cwd_below = initial ? g_init_pkg->cwd_descendant_rights.bits : 0;
    req.source = stdio[0];
    req.sink = stdio[1];
    req.report = stdio[2];
    req.grants = offers;
    req.grant_count = count;
    req.runtime = "mlibc";
    req.adapter_data = adapter_data;
    req.adapter_len = bytes;
    req.startup = reinterpret_cast<const uint8_t *>(&startup_blob);
    req.startup_len = startup_size();
    req.caught = startup_native_caught(startup_blob);

    groups_lock.lock();
    GroupChoice group;
    error = choose_group_locked(pgid, &group);
    if (!error) {
        req.group = group.handle;
        HandleID process = HandleID_NONE;
        const auto result = static_cast<SysError>(vespertine_launch_suspended(&req, sizeof(req), &process));
        error = result == SysError_BufferFull ? E2BIG : map_error(result);
        if (!error)
            error = adopt_child(process, group, pid);
        if (error && group.fresh)
            sys_close(group.handle);
    }
    groups_lock.unlock();
    release();
    return error;
}

int spawn_native(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                 const posix_spawnattr_t *attrs, char *const argv[], char *const envp[], bool search,
                 pid_t pgid) {
    ensure_handles();
    if (!path || !*path)
        return ENOENT;
    spawn_lock.lock();
    int error = spawn_locked(pid, path, actions, attrs, argv, envp, search, pgid);
    spawn_lock.unlock();
    return error;
}

// Replaces this image, keeping the process: its pid, its parent's handle to it, and its
// children. The kernel builds the new handle table only from what we pass here, so
// close-on-exec fds simply aren't passed. Returns only on failure, with nothing changed.
int exec_locked(const char *path, char *const argv[], char *const envp[]) {
    for (int fd = 0; fd < MAX_CHILD_FDS; fd++)
        child_fds[fd].set = describe_fd(fd, &child_fds[fd].view) && !child_fds[fd].view.cloexec;

    HandleID image = HandleID_NONE;
    HandleID interpreter = HandleID_NONE;
    char *strings = nullptr;
    auto release = [&] {
        free(strings);
        // resolve_path leaves 0 behind when it fails, and handle 0 is our root
        for (HandleID handle : {image, interpreter}) {
            if (handle != HandleID_NONE && handle != 0)
                sys_close(handle);
        }
    };

    char exec_path[EXEC_PATH_MAX];
    HandleID stdio[3];
    size_t grant_count = 0;
    size_t args_len = 0, env_len = 0;
    int error = 0;
    if ((error = collect_fds(stdio, &grant_count)) ||
        (error = pack_strings(argv, envp, &strings, &args_len, &env_len)) ||
        (error = open_image(path, false, &image, &interpreter, exec_path, sizeof exec_path))) {
        release();
        return error;
    }

    // POSIX state for the new image: signals (with pending ones), and our children, which stay ours
    begin_startup_blob();
    capture_startup_signals(&startup_blob, nullptr, nullptr);
    startup_blob.parent = parent_pid;

    children_lock.lock();
    for (size_t i = 0; i < child_count; i++) {
        if (children[i].handle == HandleID_NONE) {
            auto &finished = startup_blob.finished[startup_blob.finished_count++];
            finished.pid = children[i].pid;
            finished.status = children[i].status;
        } else {
            grants[grant_count++] = inherit_grant({children[i].handle, AccessRights_READ | AccessRights_WRITE,
                                     AccessRights(0), CAP_CHILD_BASE + i});
        }
    }
    children_lock.unlock();

    // The capabilities we were started with, other than fds: the kernel filters non-inheritable handles.
    // One we've closed since fails the exec with EBADF.
    if (g_init_pkg) {
        for (size_t i = 0; i < g_init_pkg->capabilities_len; i++) {
            const CapabilityGrant &grant = g_init_pkg->capabilities_ptr[i];
            if ((grant.capability >= CAP_FD_BASE && grant.capability < CAP_FD_END) ||
                (grant.capability >= CAP_CHILD_BASE && grant.capability < CAP_CHILD_END))
                continue;
            if (grant_count == SPAWN_GRANTS_MAX) {
                release();
                return E2BIG;
            }
            grants[grant_count++] = inherit_grant(grant);
        }
    }

    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;

    ImageRequest req{};
    req.name_ptr = reinterpret_cast<uintptr_t>(name);
    req.name_len = strnlen(name, PROC_NAME_LEN_MAX);
    req.exec_handle = image;
    req.interpreter = interpreter;
    req.cwd_handle = g_cwd_handle;
    req.source = {stdio[0], GrantMode_Inherit};
    req.sink = {stdio[1], GrantMode_Inherit};
    req.report = {stdio[2], GrantMode_Inherit};
    req.capabilities_ptr = reinterpret_cast<uintptr_t>(grants);
    req.capabilities_len = grant_count;
    // Split the already packed vector, preserving the original env offset.
    const size_t first = args_len ? strlen(strings) + 1 : 0;
    req.invocation_name_ptr = reinterpret_cast<uintptr_t>(strings);
    req.invocation_name_len = first ? first - 1 : 0;
    req.args_buffer_ptr = reinterpret_cast<uintptr_t>(strings + first);
    req.args_buffer_len = args_len - first;
    req.env_buffer_ptr = reinterpret_cast<uintptr_t>(strings + args_len);
    req.env_buffer_len = env_len;
    req.startup_ptr = reinterpret_cast<uintptr_t>(&startup_blob);
    req.startup_len = startup_size();
    req.caught = startup_native_caught(startup_blob);
    req.exec_path_ptr = reinterpret_cast<uintptr_t>(exec_path);
    req.exec_path_len = strlen(exec_path);

    Invocation inv{};
    inv.tag = Invocation::Tag::Invocation_Proc;
    inv.proc._0.tag = ProcOp::Tag::ProcOp_Execute;
    inv.proc._0.execute.request_ptr = reinterpret_cast<uintptr_t>(&req);
    inv.proc._0.execute.request_len = sizeof(req);

    SyscallResult result = sys_invoke(g_self_handle, &inv);
    __ensure(result.error != SysError_Success); // success never returns to this image
    release();
    return map_error(result.error);
}

int exec_native(const char *path, char *const argv[], char *const envp[]) {
    ensure_handles();
    if (!path || !*path)
        return ENOENT;
    // another thread's vfork child owns the fd table and cwd right now
    if (vfork_in_progress())
        return EAGAIN;
    spawn_lock.lock();
    int error = exec_locked(path, argv, envp);
    spawn_lock.unlock();
    return error;
}

} // namespace

void restore_startup_state() {
    if (!g_init_pkg)
        return;

    const PosixStartup *startup = nullptr;
    const size_t header = offsetof(PosixStartup, finished);
    const size_t len = g_init_pkg->startup_len;
    if (g_init_pkg->startup_ptr && len >= header) {
        const auto *candidate = reinterpret_cast<const PosixStartup *>(g_init_pkg->startup_ptr);
        if (candidate->magic == POSIX_STARTUP_MAGIC && candidate->version == POSIX_STARTUP_VERSION &&
            candidate->finished_count <= POSIX_STARTUP_FINISHED_MAX &&
            len >= header + candidate->finished_count * sizeof candidate->finished[0])
            startup = candidate;
    }

    if (startup) {
        parent_pid = startup->parent;
        g_umask = startup->umask & 0777;
    }

    // children the previous image of this process started
    children_lock.lock();
    for (size_t i = 0; i < g_init_pkg->capabilities_len; i++) {
        const CapabilityGrant &grant = g_init_pkg->capabilities_ptr[i];
        if (grant.capability < CAP_CHILD_BASE || grant.capability >= CAP_CHILD_END)
            continue;
        ProcInfo info{};
        if (child_count == MAX_CHILDREN || proc_info(grant.id, &info)) {
            sys_close(grant.id);
            continue;
        }
        children[child_count++] = {static_cast<pid_t>(info.pid), grant.id, 0};
    }
    if (startup) {
        for (uint32_t i = 0; i < startup->finished_count && child_count < MAX_CHILDREN; i++) {
            const pid_t pid = startup->finished[i].pid;
            children[child_count++] = {pid, HandleID_NONE, startup->finished[i].status};
            if (pid >= next_finished_pid)
                next_finished_pid = pid + 1;
        }
    }
    children_lock.unlock();

    restore_startup_signals(startup, g_init_pkg->notifications_handle);
}

void vfork_reset_pgid(size_t level) {
    pending_pgids[level] = -1;
}

int signal_group(pid_t pgid, const ProcSignal *kind) {
    ensure_handles();
    groups_lock.lock();
    HandleID group = own_group();
    int error = pgid ? find_group_locked(pgid, &group) : (group == HandleID_NONE ? ESRCH : 0);
    if (!error && kind) {
        Invocation inv{};
        inv.tag = Invocation::Tag::Invocation_TaskGroup;
        inv.task_group._0.tag = TaskGroupOp::Tag::TaskGroupOp_Signal;
        inv.task_group._0.signal.code = static_cast<uint32_t>(*kind);
        error = map_error(sys_invoke(group, &inv).error);
    }
    groups_lock.unlock();
    return error;
}

pid_t record_finished_child(int wait_status) {
    children_lock.lock();
    const pid_t pid = next_finished_pid++;
    if (next_finished_pid <= 0)
        next_finished_pid = FIRST_FINISHED_PID;
    // with no room, nobody can wait for it; the vfork caller still gets a pid
    if (child_count < MAX_CHILDREN)
        children[child_count++] = {pid, HandleID_NONE, wait_status};
    children_lock.unlock();
    return pid;
}

int signal_child(pid_t pid, const ProcSignal *kind) {
    // Held across the invoke so waitpid can't close the handle underneath us.
    children_lock.lock();
    bool found = false;
    HandleID handle = HandleID_NONE;
    for (size_t i = 0; i < child_count; i++) {
        if (children[i].pid == pid) {
            found = true;
            handle = children[i].handle;
            break;
        }
    }

    // a child that has already ended accepts signals and ignores them, like a zombie
    int error = found ? 0 : ESRCH;
    if (handle != HandleID_NONE && kind) {
        Invocation inv{};
        inv.tag = Invocation::Tag::Invocation_Proc;
        inv.proc._0.tag = ProcOp::Tag::ProcOp_SendSignal;
        inv.proc._0.send_signal.code = static_cast<uint32_t>(*kind);
        error = map_error(sys_invoke(handle, &inv).error);
    }
    children_lock.unlock();
    return error;
}

int Sysdeps<PosixSpawn>::operator()(pid_t *pid, const char *path, const posix_spawn_file_actions_t *file_actions,
                                    const posix_spawnattr_t *attrs, char *const argv[], char *const envp[],
                                    bool search_path) {
    pid_t child;
    if (int error = spawn_native(&child, path, file_actions, attrs, argv, envp, search_path, -1))
        return error;
    // posix_spawn's pid argument may be null
    if (pid)
        *pid = child;
    return 0;
}

int Sysdeps<Waitpid>::operator()(pid_t pid, int *status, int flags, struct rusage *ru, pid_t *ret_pid) {
    ensure_handles();
    if (ru)
        memset(ru, 0, sizeof *ru);
    // nothing stops or continues processes here, so WUNTRACED and WCONTINUED never report
    if (flags & ~(WNOHANG | WUNTRACED | WCONTINUED))
        return EINVAL;

    // 0 and -pgid match by the group we last put each child in; one whose group we
    // don't know matches either
    const pid_t pgid = pid == 0 ? own_pgid() : -pid;
    WaitItem items[MAX_CHILDREN];
    size_t count = 0;
    children_lock.lock();
    for (size_t i = 0; i < child_count; i++) {
        if (pid > 0 && children[i].pid != pid)
            continue;
        if (pid != -1 && pid <= 0 && children[i].pgid && children[i].pgid != pgid)
            continue;
        if (children[i].handle == HandleID_NONE) {
            // a vfork child that never became a process has already ended
            const Child finished = children[i];
            children[i] = children[--child_count];
            children_lock.unlock();
            if (status)
                *status = finished.status;
            *ret_pid = finished.pid;
            return 0;
        }
        items[count++] = {children[i].handle, Signal(Signal_TERMINATED.bits), Signal(0)};
    }
    children_lock.unlock();
    if (!count)
        return ECHILD;

    // with WNOHANG, a deadline already passed: report what has exited and don't block
    const int wait_error = wait_poll_handles(items, count, flags & WNOHANG, 0);
    size_t ready = count;
    for (size_t i = 0; i < count; i++) {
        if (items[i].pending.bits & Signal_TERMINATED.bits) {
            ready = i;
            break;
        }
    }
    if (ready == count) {
        if (flags & WNOHANG) {
            *ret_pid = 0;
            return 0;
        }
        return wait_error ? wait_error : EINTR;
    }

    ProcInfo info{};
    if (int error = proc_info(items[ready].handle, &info))
        return error;

    // another thread may have reaped it while we waited
    bool reaped = false;
    children_lock.lock();
    for (size_t i = 0; i < child_count; i++) {
        if (children[i].handle == items[ready].handle) {
            children[i] = children[--child_count];
            reaped = true;
            break;
        }
    }
    children_lock.unlock();
    if (!reaped)
        return ECHILD;
    sys_close(items[ready].handle);

    if (status)
        *status = encode_status(info);
    *ret_pid = static_cast<pid_t>(info.pid);
    return 0;
}

// The kernel replaces the image in place (ProcOp::Execute), so the process keeps its pid
// and its parent keeps waiting on it. A failure returns here with nothing changed.
//
// A vfork child has no process of its own to replace: its execve is a spawn from the
// child's fd table, and the parent then returns from vfork with the new program's pid.
int Sysdeps<Execve>::operator()(const char *path, char *const argv[], char *const envp[]) {
    if (vfork_child_active()) {
        pid_t pid;
        if (int error = spawn_native(&pid, path, nullptr, nullptr, argv, envp, false, pending_pgids[vfork_level()]))
            return error;
        vfork_child_exec(pid);
    }
    return exec_native(path, argv, envp);
}

// pid 0 and our own pid are us. In a vfork child they're the child, which has no process
// until it execs: setpgid records the group, and the spawn joins it. getpid() there is
// the parent's, so a child naming that pid as the group asks for a group of its own.
int Sysdeps<SetPgid>::operator()(pid_t pid, pid_t pgid) {
    ensure_handles();
    if (pid < 0 || pgid < 0)
        return EINVAL;
    const pid_t self = self_info().pid;

    if (vfork_child_active() && (pid == 0 || pid == self)) {
        if (pgid == self)
            pgid = 0;
        if (pgid) {
            groups_lock.lock();
            HandleID group;
            int error = find_group_locked(pgid, &group);
            groups_lock.unlock();
            if (error)
                return EPERM;
        }
        pending_pgids[vfork_level()] = pgid;
        return 0;
    }

    groups_lock.lock();
    children_lock.lock();
    HandleID process = g_self_handle;
    Child *child = nullptr;
    if (pid != 0 && pid != self) {
        for (size_t i = 0; i < child_count; i++) {
            if (children[i].pid == pid && children[i].handle != HandleID_NONE) {
                child = &children[i];
                process = child->handle;
                break;
            }
        }
        if (!child) {
            children_lock.unlock();
            groups_lock.unlock();
            return ESRCH;
        }
    }
    const pid_t target = child ? pid : self;
    if (!pgid)
        pgid = target;

    // a new group only for the process that will lead it
    HandleID group;
    bool fresh = false;
    int error = find_group_locked(pgid, &group);
    if (error && pgid == target) {
        error = create_group(&group);
        fresh = !error;
    } else if (error) {
        error = EPERM;
    }
    if (!error)
        error = assign_group(group, process);
    if (!error && child)
        child->pgid = pgid;
    if (fresh) {
        if (error)
            sys_close(group);
        else
            remember_group_locked(pgid, group);
    }
    children_lock.unlock();
    groups_lock.unlock();
    return error;
}

int Sysdeps<GetPgid>::operator()(pid_t pid, pid_t *pgid) {
    ensure_handles();
    if (pid < 0)
        return ESRCH;
    const pid_t self = self_info().pid;
    if (pid == 0 || pid == self) {
        *pgid = own_pgid();
        return 0;
    }
    const pid_t own = own_pgid();
    int error = ESRCH;
    children_lock.lock();
    for (size_t i = 0; i < child_count; i++) {
        if (children[i].pid == pid) {
            *pgid = children[i].pgid ? children[i].pgid : own;
            error = 0;
            break;
        }
    }
    children_lock.unlock();
    return error;
}

// No sessions: a session is its process group.
int Sysdeps<GetSid>::operator()(pid_t pid, pid_t *sid) {
    return Sysdeps<GetPgid>{}(pid, sid);
}

int Sysdeps<SetSid>::operator()(pid_t *sid) {
    ensure_handles();
    const pid_t self = self_info().pid;
    if (!vfork_child_active() && own_pgid() == self)
        return EPERM;
    if (int error = Sysdeps<SetPgid>{}(0, 0))
        return error;
    *sid = self;
    return 0;
}

// The terminal keeps no foreground group yet: Gloam's is whichever Dusk job holds the
// keyboard. These keep what this process set, so a shell's own job control agrees with itself.
int Sysdeps<Tcgetpgrp>::operator()(int fd, pid_t *pgrp) {
    if (int error = Sysdeps<Isatty>{}(fd))
        return error;
    *pgrp = __atomic_load_n(&tty_pgrp, __ATOMIC_RELAXED);
    if (!*pgrp)
        *pgrp = own_pgid();
    return 0;
}

int Sysdeps<Tcsetpgrp>::operator()(int fd, pid_t pgrp) {
    if (int error = Sysdeps<Isatty>{}(fd))
        return error;
    if (pgrp <= 0)
        return EINVAL;
    groups_lock.lock();
    HandleID group;
    int error = find_group_locked(pgrp, &group);
    groups_lock.unlock();
    if (error)
        return EPERM;
    __atomic_store_n(&tty_pgrp, pgrp, __ATOMIC_RELAXED);
    return 0;
}

// Fixed facts until something enforces limits: the loader's main stack, the fd table's
// capacity, and no core dumps. Everything else is unlimited.
int Sysdeps<GetRlimit>::operator()(int resource, struct rlimit *limit) {
    if (resource < 0 || resource >= RLIMIT_NLIMITS)
        return EINVAL;
    rlim_t value = RLIM_INFINITY;
    switch (resource) {
        case RLIMIT_STACK:
            value = 8 * 1024 * 1024;
            break;
        case RLIMIT_NOFILE:
            ensure_handles();
            value = g_fd_table.capacity;
            break;
        case RLIMIT_CORE:
            value = 0;
            break;
    }
    limit->rlim_cur = value;
    limit->rlim_max = value;
    return 0;
}

// Nothing is adjustable yet: a request that changes nothing succeeds, anything else is refused.
int Sysdeps<SetRlimit>::operator()(int resource, const struct rlimit *limit) {
    struct rlimit current;
    if (int error = Sysdeps<GetRlimit>()(resource, &current))
        return error;
    if (limit->rlim_cur > limit->rlim_max)
        return EINVAL;
    if (limit->rlim_cur == current.rlim_cur && limit->rlim_max == current.rlim_max)
        return 0;
    return EPERM;
}

#endif // !MLIBC_BUILDING_RTLD

} // namespace mlibc
