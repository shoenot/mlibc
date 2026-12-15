#pragma once

#include "mlibc/sysdeps.hpp"
#include <mlibc/all-sysdeps.hpp>
#include <abi/vespertine_abi.hpp>
#include <abi/flags.hpp>
#include <abi-bits/termios.h>
#include <abi-bits/ioctls.h>
#include "mlibc/sysdep-tags.hpp"
#include "syscall.hpp"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <bits/ensure.h>

struct Tcb;

struct FdTable {
    HandleID *entries;
    size_t capacity;
};

extern const ProcessInitPackage *g_init_pkg;
extern HandleID g_root_handle;
extern HandleID g_cwd_handle;
// The process's umask. The kernel has no umask: mlibc applies it to the mode
// label it sets on files it creates, and passes it to new images.
extern mode_t g_umask;
extern HandleID g_self_handle;
extern HandleID g_sink_handle;
extern HandleID g_report_handle;
extern HandleID g_mem_pool;
#define STATIC_FD_BOOTSTRAP_CAP 256
extern FdTable g_fd_table;
extern size_t *g_fd_dir_offsets;

int map_error(SysError err);

namespace mlibc {

// An fd that reads and writes the object directly, at a cursor: a regular file or a
// device. Anything else at fds 0-2 is a packet pipeline, and spawn can't pass it on.
inline bool is_plain_file(const struct stat &st) {
    return S_ISREG(st.st_mode) || S_ISCHR(st.st_mode);
}

void ensure_handles();
void register_signal_thread(Tcb *child, void *entry);
void unregister_signal_thread(Tcb *thread);
struct SignalWait {
    HandleID event;
    uint64_t previousMask, previousWait, previousSavedMasks;
    HandleID previousEvent;
};
int begin_signal_wait(SignalWait &wait, const sigset_t *mask);
void end_signal_wait(SignalWait &wait);
int attach_owned_fd(int fd, HandleID handle, int flags);
int close_fd_slot(int fd);
int install_fd(HandleID handle, int *fd, int flags = O_RDONLY);
int duplicate_fd_to(int oldfd, int newfd, int flags);
int duplicate_fd_from(int oldfd, int minimum, int flags, int *newfd);
int resolve_path(const char *path, AccessRights rights, HandleID *handle);
int resolve_path_from(const char *path, HandleID start, AccessRights rights, HandleID *handle);
int resolve_parent(const char *path, HandleID start, AccessRights rights, HandleID *parent, const char **name, char *storage, size_t storage_size);
HandleID find_capability(CapabilityID capability);
int create_socket_pair(HandleID *read_end, HandleID *write_end);
int stat_handle(HandleID handle, struct stat *statbuf);
int set_append(HandleID handle, bool enabled);
int read_exact_handle(HandleID handle, void *buffer, size_t size, bool *eof);
char *find_last_char(char *string, char character);
int local_monotonic_ns(size_t *now);


#ifndef MLIBC_BUILDING_RTLD
// Private signals of the packet cursor event. An error-only poll that found
// buffered bytes watches cursor_empty so it can resume probing as they drain.
constexpr uint32_t cursor_readable = Signal::USER_0;
constexpr uint32_t cursor_error = Signal::USER_1;
constexpr uint32_t cursor_empty = Signal::USER_2;

struct OpenDescription;
struct PollFdState {
    OpenDescription *description;
    HandleID handle;
    bool input;
    bool output;
};
void pin_poll_fd(int fd, PollFdState &state);
void unpin_poll_fd(const PollFdState &state);
int probe_poll_input(OpenDescription *description, HandleID &wake, short &events, bool &retry);
int wait_poll_handles(WaitItem *items, size_t count, bool timed, size_t deadline_ns);

void mark_pipeline_input(int fd);
void mark_pipeline_output(int fd);

bool pipeline_read(int fd, void *buf, size_t count,
                   ssize_t *bytes_read, int &error);
bool pipeline_write(int fd, const void *buf, size_t count,
                    ssize_t *bytes_written, int &error);
bool pipeline_stat(int fd, struct stat *out);

int signal_child(pid_t pid, const ProcSignal *kind);
// pgid 0 is our own group; a null kind only checks that the group exists
int signal_group(pid_t pgid, const ProcSignal *kind);

// vfork (sysdeps_vfork.cpp). The child runs on the parent's thread until it execs or
// exits; these let the rest of the sysdeps tell the two apart.
bool vfork_child_active();
bool vfork_holds_cwd(HandleID handle);
// the running vfork child's nesting depth less one, on the thread that runs it
size_t vfork_level();
// forgets the group a vfork child at this level chose with setpgid
void vfork_reset_pgid(size_t level);
[[noreturn]] void vfork_child_exec(pid_t pid);
[[noreturn]] void vfork_child_exit(int wait_status);

// vfork children may nest, on the thread that runs the outermost one, this deep.
constexpr size_t VFORK_DEPTH_MAX = 4;

// State saved before a vfork child runs and restored when it's done. level is the
// child's nesting depth less one: 0 saves the process's own state.
void vfork_save_fds(size_t level);
void vfork_restore_fds(size_t level);
void vfork_save_signals(size_t level);
// Signals that arrived for the process while its children ran; only level 0 reports them.
uint64_t vfork_restore_signals(size_t level);
void vfork_deliver_signals(uint64_t deferred);
// A child that ended before it became a process; waitpid reports wait_status for it.
pid_t record_finished_child(int wait_status);

// What a spawn needs to pass an fd down to a child.
struct FdView {
    HandleID handle;
    int status_flags;
    bool cloexec;
    bool pipeline_input;
    bool pipeline_output;
};
bool describe_fd(int fd, FdView *out);
// true while any thread runs a vfork child
bool vfork_in_progress();

// POSIX state the kernel has no notion of, passed to a new image as the opaque startup blob
// of Spawn and Execute. Signal sets are POSIX: bit (sig - 1).
constexpr uint32_t POSIX_STARTUP_MAGIC = 0x7853506d; // "mPSx"
constexpr uint32_t POSIX_STARTUP_VERSION = 2;
constexpr size_t POSIX_STARTUP_FINISHED_MAX = 64;

struct PosixStartup {
    uint32_t magic;
    uint32_t version;
    uint64_t blocked;
    uint64_t ignored;
    uint64_t pending;
    // pid of the process that waits for this one: the spawner, kept across exec
    int32_t parent;
    // the umask, inherited across spawn and exec
    uint32_t umask;
    // vfork children that never became processes, still waiting for waitpid
    uint32_t finished_count;
    struct {
        int32_t pid;
        int32_t status;
    } finished[POSIX_STARTUP_FINISHED_MAX];
};
static_assert(sizeof(PosixStartup) <= STARTUP_MAX);

// The calling image's signal state as a new image inherits it: dispositions other than
// SIG_IGN become SIG_DFL. mask replaces the blocked set and reset lists signals to return to
// SIG_DFL, for posix_spawn's SETSIGMASK and SETSIGDEF; either may be null.
void capture_startup_signals(PosixStartup *out, const sigset_t *mask, const sigset_t *reset);
// The native set a new image with these signals must catch from its first instruction.
uint64_t startup_native_caught(const PosixStartup &startup);
// Installs inherited signal state, and adopts the receiver Execute claimed for us.
void restore_startup_signals(const PosixStartup *startup, HandleID receiver);
// Called once before main: restores what the previous image or the spawner handed over.
void restore_startup_state();
#endif

} // namespace mlibc
