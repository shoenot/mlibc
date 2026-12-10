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

struct FdTable {
    HandleID *entries;
    size_t capacity;
};

extern const ProcessInitPackage *g_init_pkg;
extern HandleID g_root_handle;
extern HandleID g_cwd_handle;
extern HandleID g_self_handle;
extern HandleID g_sink_handle;
extern HandleID g_report_handle;
extern HandleID g_mem_pool;
#define STATIC_FD_BOOTSTRAP_CAP 256
extern FdTable g_fd_table;
extern size_t *g_fd_dir_offsets;

int map_error(SysError err);

namespace mlibc {

void ensure_handles();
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

// vfork (sysdeps_vfork.cpp). The child runs on the parent's thread until it execs or
// exits; these let the rest of the sysdeps tell the two apart.
bool vfork_child_active();
bool vfork_holds_cwd(HandleID handle);
[[noreturn]] void vfork_child_exec(pid_t pid);
[[noreturn]] void vfork_child_exit(int wait_status);

// State saved before a vfork child runs and restored when it's done.
void vfork_save_fds();
void vfork_restore_fds();
void vfork_save_signals();
uint64_t vfork_restore_signals();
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
#endif

} // namespace mlibc
