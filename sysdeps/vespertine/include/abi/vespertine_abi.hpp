#pragma once
// Hand-maintained mirror of os/lib/vespertine-abi. Every layout here must match the
// #[repr(C)] definitions there and the offsets decoded by os/lib/vespertine-abi/src/wire.rs.
// The static_asserts at the bottom pin the parts the kernel decodes by offset.
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <abi/flags.hpp>
#include <abi-bits/termios.h>
#include <new>

using HandleID = uintptr_t;
using UserID = uint16_t;
using CapabilityID = uintptr_t;

// HandleID::NONE and HandleID::LOCAL
constexpr static const HandleID HANDLE_NONE = UINTPTR_MAX;
constexpr static const HandleID HANDLE_LOCAL = UINTPTR_MAX - 1;

constexpr static const uintptr_t AT_VESPERTINE_INITPKG = 0x6fff0001;

constexpr static const uintptr_t TAG_ARG_FILE_0 = 0x1000;
constexpr static const uintptr_t TAG_ARG_FILE_1 = 0x1001;

constexpr static const CapabilityID CAP_LOGGER = 0x2000;
constexpr static const CapabilityID CAP_PROCMAN = 0x2002;
constexpr static const CapabilityID CAP_FRAMEBUFFER = 0x2005;
constexpr static const CapabilityID CAP_LOG_READER = 0x2006;
constexpr static const CapabilityID CAP_SERIAL_WRITE = 0x2007;
constexpr static const CapabilityID CAP_SYSINFO = 0x2009;
constexpr static const CapabilityID CAP_BOOT_VOLUME = 0x200a;
constexpr static const CapabilityID CAP_READY = 0x200b;
constexpr static const CapabilityID CAP_SPAWN = 0x200c;

constexpr static const CapabilityID CAP_LAUNCHER_CONNECT = 0x2100;
constexpr static const CapabilityID CAP_VREG_CONNECT = 0x2101;
constexpr static const CapabilityID CAP_AUTH_CONNECT = 0x2102;

constexpr static const CapabilityID CAP_APP_TERM_REQUEST = 0x3000;
constexpr static const CapabilityID CAP_APP_TERM_REPLY = 0x3001;
constexpr static const CapabilityID CAP_TERM_CONNECT = 0x3002;

constexpr static const CapabilityID CAP_SERVICE_PUBLISH = 0x9000;
constexpr static const CapabilityID CAP_DEVICE_PUBLISH = 0x9001;

constexpr static const CapabilityID CAP_FD_BASE = 0x10000;
constexpr static const CapabilityID CAP_FD_END = 0x13000;
constexpr static const size_t FD_PLAIN = 0;
constexpr static const size_t FD_PIPELINE_INPUT = 1;
constexpr static const size_t FD_PIPELINE_OUTPUT = 2;
// a POSIX image's child processes, handed to its replacement across execve: CAP_CHILD_BASE + index
constexpr static const CapabilityID CAP_CHILD_BASE = 0x13000;
constexpr static const CapabilityID CAP_CHILD_END = 0x14000;

constexpr static const UserID SYSTEM_USER = 0;

constexpr static const size_t PROC_NAME_LEN_MAX = 128;
constexpr static const size_t SPAWN_ARGS_MAX = 2 * 1024 * 1024;
constexpr static const size_t SPAWN_GRANTS_MAX = 1024;
// largest startup blob Spawn and Execute accept (kernel/src/process/procman.rs STARTUP_MAX)
constexpr static const size_t STARTUP_MAX = 4096;

// Namespace bindings for ProcManOp::CreateNamespace. Each record is
// [handle: u64 LE][kind: u8][rights: u8][path_len: u16 LE], then for TREE and SLOT a
// descendant rights byte, then path_len UTF-8 bytes. There is no padding between records.
constexpr static const size_t NAMESPACE_BINDINGS_MAX_BYTES = 16 * 1024;
constexpr static const size_t NAMESPACE_BINDING_HEADER_LEN = 12;
constexpr static const uint8_t NAMESPACE_BINDING_OBJECT = 0;
constexpr static const uint8_t NAMESPACE_BINDING_TREE = 2;
constexpr static const uint8_t NAMESPACE_BINDING_SLOT = 3;
// An empty synthetic directory. The handle must be 0 and the rights empty.
constexpr static const uint8_t NAMESPACE_BINDING_DIRECTORY = 4;

// Native process-control requests (vespertine_abi::ProcSignal).
enum class ProcSignal : uint32_t {
    Kill = 1,
    Interrupt = 2,
    Terminate = 3,
    Hangup = 4,
    Quit = 5,
    ChildExited = 6,
    WindowChanged = 7,
};

constexpr uint32_t PROC_FAULT_PAGE = 1;
constexpr uint32_t PROC_FAULT_GENERAL_PROTECTION = 2;
constexpr uint32_t PROC_FAULT_INVALID_OPCODE = 3;

struct CapabilityGrant {
    HandleID id;
    AccessRights rights;
    AccessRights descendant_rights;
    CapabilityID capability;
};

struct ProcessInitPackage {
    HandleID root_handle;
    HandleID self_handle;
    HandleID source_handle;
    HandleID sink_handle;
    // diagnostics for whoever started this process, HANDLE_NONE if there are none
    HandleID report_handle;
    HandleID memory_pool_handle;
    HandleID cwd_handle;
    CapabilityGrant *capabilities_ptr;
    uintptr_t capabilities_len;
    uintptr_t argc;
    const char **argv;
    const char **envp;
    AccessRights root_rights;
    AccessRights root_descendant_rights;
    AccessRights cwd_rights;
    AccessRights cwd_descendant_rights;
    // the opaque blob the previous image or the spawner passed, null if there is none
    const unsigned char *startup_ptr;
    uintptr_t startup_len;
    // receiver for the signals Execute's caught set claimed, or HANDLE_NONE
    HandleID notifications_handle;
    HandleID task_group_handle;
};

// Where the kernel places a new process's standard handles.
enum vespertine_std_handle {
    VESPERTINE_HANDLE_ROOT = 0,
    VESPERTINE_HANDLE_SELF = 1,
    VESPERTINE_HANDLE_SOURCE = 2,
    VESPERTINE_HANDLE_SINK = 3,
    VESPERTINE_HANDLE_MEMORY_POOL = 4,
    VESPERTINE_HANDLE_CWD = 5,
    VESPERTINE_HANDLE_REPORT = 6,
};

enum class SysError : size_t {
    Success = 0,
    InvalidPointer = 1,
    BadAddress = 2,
    OutOfMemory = 3,
    InvalidHandle = 21,
    AccessDenied = 22,
    InvalidArgument = 23,
    UnsupportedOperation = 24,
    BufferFull = 25,
    WouldBlock = 26,
    PoolExhausted = 27,
    NameTooLong = 28,
    InvalidEncoding = 29,
    NotMapped = 30,
    NotFound = 31,
    Io = 32,
    NoSpace = 33,
    BrokenPipe = 34,
    IsDirectory = 35,
    DirectoryNotEmpty = 36,
    NotDirectory = 37,
    CrossDeviceLink = 38,
    TypeMismatch = 39,
    TextBusy = 40,
    UnknownSyscall = 41,
    NotExecutable = 42,
    ThreadSpawnFail = 50,
};

struct SyscallResult {
    size_t value;
    SysError error;
};

enum class ObjectType : uint32_t {
    File = 1,
    Directory = 2,
    Other = 3,
    Device = 4,
};

// ObjectType bits, for opens that accept more than one kind
constexpr uint8_t ACCEPT_FILE = 1 << 0;
constexpr uint8_t ACCEPT_DIRECTORY = 1 << 1;
constexpr uint8_t ACCEPT_OTHER = 1 << 2;
constexpr uint8_t ACCEPT_DEVICE = 1 << 3;
constexpr uint8_t ACCEPT_ANY = ACCEPT_FILE | ACCEPT_DIRECTORY | ACCEPT_OTHER | ACCEPT_DEVICE;

struct FileStat {
    uint32_t object_type;
    uint32_t mode;
    UserID user;
    uint32_t _group;
    uint64_t inode;
    uint64_t device;
    uint64_t size;
    uint32_t block_size;
    uint64_t blocks;
    uint32_t nlink;
    int64_t atime_sec;
    int64_t atime_nsec;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t ctime_sec;
    int64_t ctime_nsec;
};

struct FsStats {
    uint64_t total_blocks;
    uint64_t free_blocks;
    uint64_t available_blocks;
    uint64_t total_inodes;
    uint64_t free_inodes;
    uint64_t filesystem_id;
    uint32_t block_size;
    uint32_t maximum_name_length;
    uint32_t filesystem_kind;
    uint32_t flags;
};

constexpr uint32_t FILESYSTEM_READ_ONLY = 1 << 0;
constexpr uint32_t FILESYSTEM_RECORDS_ATIME = 1 << 1;

constexpr int64_t TIME_NOW = (int64_t(1) << 30) - 1;
constexpr int64_t TIME_OMIT = (int64_t(1) << 30) - 2;

enum class ProcState { Running, Terminating, Terminated, Suspended };
enum class ProcTermReason { None, Exited, Terminated, Faulted, TerminatedBySignal, Aborted };

struct ProcInfo {
    uintptr_t pid;
    UserID user;
    uint16_t name_len;
    uint16_t reserved;
    uint8_t name[PROC_NAME_LEN_MAX];
    ProcState state;
    uintptr_t active_threads;
    uintptr_t memory_usage;
    ProcTermReason term_reason;
    uint32_t term_code;
    uintptr_t term_detail;
};

struct WaitItem {
    HandleID handle;
    Signal signal;
    Signal pending;
};

// Invoked on HANDLE_LOCAL: operations on the calling process that need no capability.
struct LocalOp {
  enum class Tag {
    LocalOp_CreateSocketPair,
    LocalOp_CreatePacketPipe,
    LocalOp_CreatePortal,
    LocalOp_CreateEvent,
    LocalOp_GetMonotonicTime,
    LocalOp_GetRealTime,
    LocalOp_Sleep,
    LocalOp_GetRandom,
    LocalOp_CreateTaskGroup,
  };

  struct LocalOp_CreatePortal_Body {
    CapabilityID capability;
    AccessRights max_rights;
  };

  struct LocalOp_GetRealTime_Body {
    uintptr_t s_ptr;
    uintptr_t ns_ptr;
  };

  struct LocalOp_Sleep_Body {
    uintptr_t ns;
  };

  struct LocalOp_GetRandom_Body {
    uintptr_t buffer_ptr;
    uintptr_t len;
  };

  Tag tag;
  union {
    LocalOp_CreatePortal_Body create_portal;
    LocalOp_GetRealTime_Body get_real_time;
    LocalOp_Sleep_Body sleep;
    LocalOp_GetRandom_Body get_random;
  };
};

enum class ThreadOp {
  ThreadOp_Kill,
  ThreadOp_Join,
  ThreadOp_GetID,
};

enum class PathEdit : uint8_t {
  CreateFile = 0,
  CreateDirectory = 1,
  Unlink = 2,
  RemoveDirectory = 3,
};

struct DirectoryOp {
  enum class Tag {
    DirectoryOp_Link,
    DirectoryOp_Unlink,
    DirectoryOp_Lookup,
    DirectoryOp_List,
    DirectoryOp_CreateFile,
    DirectoryOp_CreateDir,
    // Resolves a path beneath the invoked namespace. Relative paths start at start.
    DirectoryOp_Resolve,
    DirectoryOp_RemoveDir,
    DirectoryOp_Rename,
    DirectoryOp_OpenTyped,
    DirectoryOp_OpenDirectory,
    DirectoryOp_OpenBeneath,
    DirectoryOp_ExportTree,
    // Creates or removes the last component of a path. Create slots only work this way.
    DirectoryOp_EditPath,
    DirectoryOp_RenamePath,
    // The path of a directory handle in the caller's view.
    DirectoryOp_ViewPath,
    // Opens whatever is at a path if its type is accepted, with rights chosen by that type.
    DirectoryOp_OpenAny,
  };

  struct DirectoryOp_Link_Body {
    uintptr_t name;
    uintptr_t name_len;
    HandleID handle_id;
  };

  struct DirectoryOp_Unlink_Body {
    uintptr_t name;
    uintptr_t name_len;
  };

  struct DirectoryOp_Lookup_Body {
    uintptr_t name;
    uintptr_t name_len;
  };

  struct DirectoryOp_List_Body {
    uintptr_t offset;
    HandleID sink;
    uint32_t request_id;
  };

  struct DirectoryOp_CreateFile_Body {
    uintptr_t name;
    uintptr_t name_len;
  };

  struct DirectoryOp_CreateDir_Body {
    uintptr_t name;
    uintptr_t name_len;
  };

  struct DirectoryOp_Resolve_Body {
    HandleID start;
    uintptr_t path_ptr;
    uintptr_t path_len;
    AccessRights rights;
  };

  struct DirectoryOp_RemoveDir_Body {
    uintptr_t name;
    uintptr_t name_len;
  };

  struct DirectoryOp_Rename_Body {
    uintptr_t name;
    uintptr_t name_len;
    HandleID destination_parent;
    uintptr_t destination_name;
    uintptr_t destination_name_len;
  };

  struct DirectoryOp_OpenTyped_Body {
    HandleID start;
    uintptr_t path_ptr;
    uintptr_t path_len;
    AccessRights rights;
    ObjectType expected;
  };

  struct DirectoryOp_OpenDirectory_Body {
    HandleID start;
    uintptr_t path_ptr;
    uintptr_t path_len;
    AccessRights rights;
    AccessRights descendant_rights;
  };

  struct DirectoryOp_OpenBeneath_Body {
    uintptr_t path_ptr;
    uintptr_t path_len;
    AccessRights rights;
    AccessRights descendant_rights;
  };

  struct DirectoryOp_ExportTree_Body {
    AccessRights rights;
    AccessRights descendant_rights;
  };

  struct DirectoryOp_EditPath_Body {
    HandleID start;
    uintptr_t path_ptr;
    uintptr_t path_len;
    PathEdit edit;
  };

  struct DirectoryOp_RenamePath_Body {
    HandleID start;
    uintptr_t from_ptr;
    uintptr_t from_len;
    uintptr_t to_ptr;
    uintptr_t to_len;
  };

  struct DirectoryOp_ViewPath_Body {
    uintptr_t buffer_ptr;
    uintptr_t buffer_len;
  };

  struct DirectoryOp_OpenAny_Body {
    HandleID start;
    uintptr_t path_ptr;
    uintptr_t path_len;
    uint8_t accept;
    AccessRights rights;
    AccessRights optional;
    AccessRights directory_rights;
    AccessRights directory_descendants;
  };

  Tag tag;
  union {
    DirectoryOp_Link_Body link;
    DirectoryOp_Unlink_Body unlink;
    DirectoryOp_Lookup_Body lookup;
    DirectoryOp_List_Body list;
    DirectoryOp_CreateFile_Body create_file;
    DirectoryOp_CreateDir_Body create_dir;
    DirectoryOp_Resolve_Body resolve;
    DirectoryOp_RemoveDir_Body remove_dir;
    DirectoryOp_Rename_Body rename;
    DirectoryOp_OpenTyped_Body open_typed;
    DirectoryOp_OpenDirectory_Body open_directory;
    DirectoryOp_OpenBeneath_Body open_beneath;
    DirectoryOp_ExportTree_Body export_tree;
    DirectoryOp_EditPath_Body edit_path;
    DirectoryOp_RenamePath_Body rename_path;
    DirectoryOp_ViewPath_Body view_path;
    DirectoryOp_OpenAny_Body open_any;
  };
};

struct FileOp {
  enum class Tag {
    FileOp_Read,
    FileOp_Write,
    FileOp_Stat,
    FileOp_GetVmo,
    FileOp_Seek,
    FileOp_Truncate,
    FileOp_GetPrivateVmo,
    FileOp_Sync,
    FileOp_SubmitReadAt,
    FileOp_SubmitWriteAt,
    FileOp_ChangePermissions,
    FileOp_ChangeOwner,
    FileOp_SetAppend,
    FileOp_FilesystemStat,
    FileOp_SetTimes,
  };

  struct FileOp_Read_Body {
    uintptr_t offset;
    uintptr_t buffer_ptr;
    uintptr_t len;
  };

  struct FileOp_Write_Body {
    uintptr_t offset;
    uintptr_t buffer_ptr;
    uintptr_t len;
  };

  struct FileOp_Stat_Body {
    uintptr_t stat_ptr;
  };

  struct FileOp_Seek_Body {
    int64_t offset;
    uint8_t whence;
  };

  struct FileOp_Truncate_Body {
    uintptr_t size;
  };

  struct FileOp_GetPrivateVmo_Body {
    uintptr_t offset;
    uintptr_t len;
  };

  struct FileOp_SubmitReadAt_Body {
    HandleID queue;
    uintptr_t file_offset;
    HandleID buffer;
    uintptr_t buffer_offset;
    uintptr_t len;
    uintptr_t cookie;
  };

  struct FileOp_SubmitWriteAt_Body {
    HandleID queue;
    uintptr_t file_offset;
    HandleID buffer;
    uintptr_t buffer_offset;
    uintptr_t len;
    uintptr_t cookie;
  };

  struct FileOp_ChangePermissions_Body {
    uint16_t new_;
  };

  struct FileOp_ChangeOwner_Body {
    UserID new_;
  };

  struct FileOp_SetAppend_Body {
      uint8_t enabled;
  };

  struct FileOp_FilesystemStat_Body {
    uintptr_t stat_ptr;
  };

  struct FileOp_SetTimes_Body {
    int64_t accessed_time_s;
    int64_t accessed_time_ns;
    int64_t modified_time_s;
    int64_t modified_time_ns;
  };

  Tag tag;
  union {
    FileOp_Read_Body read;
    FileOp_Write_Body write;
    FileOp_Stat_Body stat;
    FileOp_Seek_Body seek;
    FileOp_Truncate_Body truncate;
    FileOp_GetPrivateVmo_Body get_private_vmo;
    FileOp_SubmitReadAt_Body submit_read_at;
    FileOp_SubmitWriteAt_Body submit_write_at;
    FileOp_ChangePermissions_Body change_permissions;
    FileOp_ChangeOwner_Body change_owner;
    FileOp_SetAppend_Body set_append;
    FileOp_FilesystemStat_Body filesystem_stat;
    FileOp_SetTimes_Body set_times;
  };
};

struct VmoOp {
  enum class Tag {
    VmoOp_GetPage,
    VmoOp_Resize,
    VmoOp_Clone,
    VmoOp_MapIntoProc,
  };

  struct VmoOp_GetPage_Body {
    uintptr_t offset;
  };

  struct VmoOp_Resize_Body {
    uintptr_t new_size;
  };

  struct VmoOp_Clone_Body {
    uintptr_t offset;
    uintptr_t len;
  };

  struct VmoOp_MapIntoProc_Body {
    uintptr_t vaddr;
    uintptr_t len;
    uintptr_t vm_flags;
  };

  Tag tag;
  union {
    VmoOp_GetPage_Body get_page;
    VmoOp_Resize_Body resize;
    VmoOp_Clone_Body clone;
    VmoOp_MapIntoProc_Body map_into_proc;
  };
};

struct ProcOp {
  enum class Tag {
    ProcOp_Resume,
    ProcOp_Terminate,
    ProcOp_GetInfo,
    ProcOp_SpawnThread,
    ProcOp_InsertHandle,
    ProcOp_SetFsBase,
    ProcOp_Unmap,
    ProcOp_Mprotect,
    ProcOp_SendSignal,
    ProcOp_ClaimNotifications,
    ProcOp_Exit,
    ProcOp_Abort,
    // Replaces this process's image, keeping the process. Returns only on failure.
    ProcOp_Execute,
  };

  struct ProcOp_Terminate_Body {
    uint32_t reason;
  };

  struct ProcOp_GetInfo_Body {
    uintptr_t info_ptr;
  };

  struct ProcOp_SpawnThread_Body {
    uintptr_t entry;
    uintptr_t arg;
    uintptr_t stack_size;
    uint8_t priority;
  };

  struct ProcOp_InsertHandle_Body {
    HandleID source_handle;
    AccessRights rights;
    AccessRights descendant_rights;
  };

  struct ProcOp_SetFsBase_Body {
    uintptr_t fs_base;
  };

  struct ProcOp_Unmap_Body {
    uintptr_t vaddr;
    uintptr_t len;
  };

  struct ProcOp_Mprotect_Body {
    uintptr_t vaddr;
    uintptr_t len;
    uintptr_t prot;
  };

  struct ProcOp_SendSignal_Body {
    uint32_t code;
  };

  struct ProcOp_ClaimNotifications_Body {
    uint64_t signals; 
  };

  struct ProcOp_Exit_Body {
    uint32_t code;
  };

  struct ProcOp_Abort_Body {
    uint32_t code;
  };

  struct ProcOp_Execute_Body {
    uintptr_t name_ptr;
    uintptr_t name_len;
    HandleID exec_handle;
    HandleID interpreter;
    HandleID cwd_handle;
    HandleID source;
    HandleID sink;
    HandleID report;
    uintptr_t capabilities_ptr;
    uintptr_t capabilities_len;
    uintptr_t args_buffer_ptr;
    uintptr_t args_buffer_len;
    uintptr_t env_buffer_ptr;
    uintptr_t env_buffer_len;
    // native signals the new image catches from its first instruction (ProcSignalSet)
    uint64_t caught;
    uintptr_t startup_ptr;
    uintptr_t startup_len;
  };

  Tag tag;
  union {
    ProcOp_Terminate_Body terminate;
    ProcOp_GetInfo_Body get_info;
    ProcOp_SpawnThread_Body spawn_thread;
    ProcOp_InsertHandle_Body insert_handle;
    ProcOp_SetFsBase_Body set_fs_base;
    ProcOp_Unmap_Body unmap;
    ProcOp_Mprotect_Body mprotect;
    ProcOp_SendSignal_Body send_signal;
    ProcOp_ClaimNotifications_Body claim_notifications;
    ProcOp_Exit_Body exit;
    ProcOp_Abort_Body abort;
    ProcOp_Execute_Body execute;
  };
};

struct SpawnCredentials {
  enum class Tag : uint32_t {
    SpawnCredentials_Inherit,
    SpawnCredentials_User,
  };

  struct SpawnCredentials_User_Body {
    UserID user;
  };

  Tag tag;
  union {
    SpawnCredentials_User_Body user;
  };
};

struct ProcManOp {
  enum class Tag : uint32_t {
    // Spawn without descendant rights: the *_descendant_rights bytes and
    // has_descendant_grants are ignored.
    ProcManOp_SpawnWithoutDescendants = 0,
    ProcManOp_List = 1,
    ProcManOp_Open = 2,
    ProcManOp_CreateNamespace = 3,
    // Creates a process from an executable handle. Arguments are NUL-terminated strings
    // in one buffer. start_suspended defers the initial thread until ProcOp::Resume.
    ProcManOp_Spawn = 4,
  };

  struct ProcManOp_Spawn_Body {
    uintptr_t name_ptr;
    uintptr_t name_len;
    HandleID exec_handle;
    HandleID root_handle;
    AccessRights root_rights;
    AccessRights root_descendant_rights;
    HandleID cwd_handle;
    AccessRights cwd_rights;
    AccessRights cwd_descendant_rights;
    HandleID source;
    HandleID sink;
    // diagnostics channel (WRITE), or HANDLE_NONE
    HandleID report;
    SpawnCredentials credentials;
    uintptr_t capabilities_ptr;
    uintptr_t capabilities_len;
    uintptr_t args_buffer_ptr;
    uintptr_t args_buffer_len;
    uintptr_t env_buffer_ptr;
    uintptr_t env_buffer_len;
    bool start_suspended;
    // interpret CapabilityGrant::descendant_rights
    bool has_descendant_grants;
    HandleID pool;
    HandleID interpreter;
    // opaque to the kernel: copied to the child, which finds it in its ProcessInitPackage
    uintptr_t startup_ptr;
    uintptr_t startup_len;
    HandleID task_group;
    uint64_t caught;
  };

  struct ProcManOp_List_Body {
    uint32_t request_id;
    uintptr_t offset;
    HandleID sink;
  };

  struct ProcManOp_Open_Body {
    uintptr_t pid;
    AccessRights rights;
  };

  struct ProcManOp_CreateNamespace_Body {
    uintptr_t bindings_ptr;
    uintptr_t bindings_len;
  };

  Tag tag;
  union {
    ProcManOp_Spawn_Body spawn;
    ProcManOp_List_Body list;
    ProcManOp_Open_Body open;
    ProcManOp_CreateNamespace_Body create_namespace;
  };
};

struct MemManOp {
  enum class Tag {
    MemManOp_CreatePool,
  };

  struct MemManOp_CreatePool_Body {
    uintptr_t limit;
  };

  Tag tag;
  union {
    MemManOp_CreatePool_Body create_pool;
  };
};

struct MemPoolOp {
  enum class Tag {
    MemPoolOp_AllocateVmo,
    MemPoolOp_CreateSubPool,
    MemPoolOp_RequestExpansion,
    MemPoolOp_CreateIoQueue,
  };

  struct MemPoolOp_AllocateVmo_Body {
    uintptr_t size;
  };

  struct MemPoolOp_CreateSubPool_Body {
    uintptr_t limit;
  };

  struct MemPoolOp_RequestExpansion_Body {
    uintptr_t additional_bytes;
  };

  struct MemPoolOp_CreateIoQueue_Body {
    uintptr_t entries;
  };

  Tag tag;
  union {
    MemPoolOp_AllocateVmo_Body allocate_vmo;
    MemPoolOp_CreateSubPool_Body create_sub_pool;
    MemPoolOp_RequestExpansion_Body request_expansion;
    MemPoolOp_CreateIoQueue_Body create_io_queue;
  };
};

struct SocketOp {
  enum class Tag {
    SocketOp_TryRead,
    SocketOp_PublishPacket,
  };

  struct SocketOp_TryRead_Body {
    uintptr_t buffer_ptr;
    uintptr_t len;
  };

  struct SocketOp_PublishPacket_Body {
    uint16_t kind;
    uint16_t flags;
    uintptr_t display_ptr;
    uintptr_t display_len;
    uintptr_t payload_ptr;
    uintptr_t payload_len;
  };

  Tag tag;
  union {
    SocketOp_TryRead_Body try_read;
    SocketOp_PublishPacket_Body publish_packet;
  };
};

struct PortalOp {
  enum class Tag {
    PortalOp_Offer,
    PortalOp_Accept,
    PortalOp_Revoke,
    PortalOp_Connect,
    PortalOp_OfferWithDescendants,
    PortalOp_AcceptWithDescendants,
  };

  struct PortalOp_Offer_Body {
    HandleID handle;
    AccessRights max_rights;
  };

  struct PortalOp_Accept_Body {
    uintptr_t offer_id;
    AccessRights requested_rights;
  };

  struct PortalOp_Revoke_Body {
    uintptr_t offer_id;
  };

  struct PortalOp_Connect_Body {
    CapabilityID capability;
    AccessRights requested_rights;
  };

  struct PortalOp_OfferWithDescendants_Body {
    HandleID handle;
    AccessRights max_rights;
    AccessRights max_descendant_rights;
  };

  struct PortalOp_AcceptWithDescendants_Body {
    uintptr_t offer_id;
    AccessRights requested_rights;
    AccessRights requested_descendant_rights;
  };

  Tag tag;
  union {
    PortalOp_Offer_Body offer;
    PortalOp_Accept_Body accept;
    PortalOp_Revoke_Body revoke;
    PortalOp_Connect_Body connect;
    PortalOp_OfferWithDescendants_Body offer_with_descendants;
    PortalOp_AcceptWithDescendants_Body accept_with_descendants;
  };
};

struct WaitOp {
  enum class Tag {
    WaitOp_One,
    WaitOp_Many,
    WaitOp_ManyTimed,
    WaitOp_ManyUntil,
  };

  struct WaitOp_One_Body {
    Signal _0;
  };

  struct WaitOp_Many_Body {
    uintptr_t items_ptr;
    uintptr_t count;
  };

  struct WaitOp_ManyTimed_Body {
    uintptr_t items_ptr;
    uintptr_t count;
    uintptr_t timeout_ns;
  };

  struct WaitOp_ManyUntil_Body {
    uintptr_t items_ptr;
    uintptr_t count;
    uintptr_t deadline_ns;
  };

  Tag tag;
  union {
    WaitOp_One_Body one;
    WaitOp_Many_Body many;
    WaitOp_ManyTimed_Body many_timed;
    WaitOp_ManyUntil_Body many_until;
  };
};

struct NotificationOp {
  enum class Tag {
    NotificationOp_TakeNotification,
    NotificationOp_SetMask,
  };

  struct NotificationOp_SetMask_Body {
    uint64_t signals; // ProcSignalSet
  };

  Tag tag;
  union {
    NotificationOp_SetMask_Body set_mask;
  };
};

struct IoQueueOp {
  enum class Tag {
    IoQueueOp_Pop,
  };

  struct IoQueueOp_Pop_Body {
    uintptr_t completion_ptr;
  };

  Tag tag;
  union {
    IoQueueOp_Pop_Body pop;
  };
};

struct TaskGroupOp {
  enum class Tag {
    TaskGroupOp_Signal,
    TaskGroupOp_Terminate,
    TaskGroupOp_Assign,
    TaskGroupOp_GetInfo,
  };

  struct TaskGroupOp_Signal_Body {
    uint32_t code;
  };

  struct TaskGroupOp_Terminate_Body {
    uint32_t reason;
  };

  struct TaskGroupOp_Assign_Body {
    HandleID process;
  };

  struct TaskGroupOp_GetInfo_Body {
    uintptr_t info_ptr;
  };

  Tag tag;
  union {
    TaskGroupOp_Signal_Body signal;
    TaskGroupOp_Terminate_Body terminate;
    TaskGroupOp_Assign_Body assign;
    TaskGroupOp_GetInfo_Body get_info;
  };
};

struct TaskGroupInfo {
  uintptr_t id;
  // pid of the first process to join; the group's pgid
  uintptr_t leader;
  uintptr_t members;
};

struct SysInfoSnapshot {
    uint32_t abi_version;
    uint32_t struct_size;

    uint32_t online_logical_cpus;
    uint32_t kernel_name_len;
    uint32_t kernel_version_len;
    uint32_t kernel_commit_len;
    uint32_t architecture_len;
    uint32_t cpu_model_len;

    uint64_t uptime_ns;
    uint64_t managed_memory_bytes;
    uint64_t free_memory_bytes;
    uint64_t total_root_bytes;
    uint64_t used_root_bytes;

    uint8_t kernel_name[32];
    uint8_t kernel_version[64];
    uint8_t kernel_commit[64];
    uint8_t architecture[16];
    uint8_t cpu_model[128];
};

struct InfoOp {
    enum class Tag : uint32_t {
        InfoOp_GetSnapshot = 0,
    };

    struct InfoOp_GetSnapshot_Body {
        uintptr_t buffer_ptr;
        uintptr_t len;
    };

    Tag tag;
    union {
        InfoOp_GetSnapshot_Body get_snapshot;
    };
};

struct VolumeOp {
  enum class Tag {
    VolumeOp_Mount,
    VolumeOp_ExportSubtree,
    VolumeOp_GetDiskUsage,
    VolumeOp_ExportSubtreeForUser,
  };

  struct VolumeOp_Mount_Body {
    AccessRights ceiling;
  };

  struct VolumeOp_ExportSubtree_Body {
    HandleID namespace_;
    uintptr_t path_ptr;
    uintptr_t path_len;
    AccessRights ceiling;
  };

  struct VolumeOp_GetDiskUsage_Body {
    uintptr_t buffer_ptr;
  };

  struct VolumeOp_ExportSubtreeForUser_Body {
    HandleID namespace_;
    uintptr_t path_ptr;
    uintptr_t path_len;
    AccessRights ceiling;
    UserID user;
  };

  Tag tag;
  union {
    VolumeOp_Mount_Body mount;
    VolumeOp_ExportSubtree_Body export_subtree;
    VolumeOp_GetDiskUsage_Body get_disk_usage;
    VolumeOp_ExportSubtreeForUser_Body export_subtree_for_user;
  };
};

struct Invocation {
  enum class Tag {
    Invocation_Local,
    Invocation_Info,
    Invocation_Directory,
    Invocation_File,
    Invocation_Vmo,
    Invocation_Proc,
    Invocation_Thread,
    Invocation_ProcessManager,
    Invocation_MemoryManager,
    Invocation_MemPool,
    Invocation_Socket,
    Invocation_Portal,
    Invocation_Wait,
    Invocation_Notification,
    Invocation_IoQueue,
    Invocation_SetEvent,
    Invocation_Volume,
    Invocation_TaskGroup,
  };

  struct Invocation_Local_Body {
    LocalOp _0;
  };

  struct Invocation_Info_Body {
    InfoOp _0;
  };

  struct Invocation_Directory_Body {
    DirectoryOp _0;
  };

  struct Invocation_File_Body {
    FileOp _0;
  };

  struct Invocation_Vmo_Body {
    VmoOp _0;
  };

  struct Invocation_Proc_Body {
    ProcOp _0;
  };

  struct Invocation_Thread_Body {
    ThreadOp _0;
  };

  struct Invocation_ProcessManager_Body {
    ProcManOp _0;
  };

  struct Invocation_MemoryManager_Body {
    MemManOp _0;
  };

  struct Invocation_MemPool_Body {
    MemPoolOp _0;
  };

  struct Invocation_Socket_Body {
    SocketOp _0;
  };

  struct Invocation_Portal_Body {
    PortalOp _0;
  };

  struct Invocation_Wait_Body {
    WaitOp _0;
  };

  struct Invocation_Notification_Body {
    NotificationOp _0;
  };

  struct Invocation_IoQueue_Body {
    IoQueueOp _0;
  };

  struct Invocation_SetEvent_Body {
    Signal signals;
  };

  struct Invocation_Volume_Body {
    VolumeOp _0;
  };

  struct Invocation_TaskGroup_Body {
    TaskGroupOp _0;
  };

  Tag tag;
  union {
    Invocation_Local_Body local;
    Invocation_Info_Body info;
    Invocation_Directory_Body directory;
    Invocation_File_Body file;
    Invocation_Vmo_Body vmo;
    Invocation_Proc_Body proc;
    Invocation_Thread_Body thread;
    Invocation_ProcessManager_Body process_manager;
    Invocation_MemoryManager_Body memory_manager;
    Invocation_MemPool_Body mem_pool;
    Invocation_Socket_Body socket;
    Invocation_Portal_Body portal;
    Invocation_Wait_Body wait;
    Invocation_Notification_Body notification;
    Invocation_IoQueue_Body io_queue;
    Invocation_SetEvent_Body set_event;
    Invocation_Volume_Body volume;
    Invocation_TaskGroup_Body task_group;
  };
};

struct Termios {
  uint32_t c_iflag;
  uint32_t c_oflag;
  uint32_t c_cflag;
  uint32_t c_lflag;
  uint8_t c_line;
  uint8_t c_cc[32];
  uint32_t c_ispeed;
  uint32_t c_ospeed;
};

struct WinSize {
  unsigned short ws_row;
  unsigned short ws_col;
  unsigned short ws_xpixel;
  unsigned short ws_ypixel;
};

// Keep these in sync with os/lib/vespertine-abi (wire.rs decodes by these offsets).
static_assert(sizeof(Invocation) == 208); // INVOCATION_WIRE_LEN

static_assert(sizeof(CapabilityGrant) == 24);
static_assert(offsetof(CapabilityGrant, rights) == 8);
static_assert(offsetof(CapabilityGrant, descendant_rights) == 9);
static_assert(offsetof(CapabilityGrant, capability) == 16);

static_assert(offsetof(ProcessInitPackage, root_handle) == 0);
static_assert(offsetof(ProcessInitPackage, self_handle) == 8);
static_assert(offsetof(ProcessInitPackage, report_handle) == 32);
static_assert(offsetof(ProcessInitPackage, memory_pool_handle) == 40);
static_assert(offsetof(ProcessInitPackage, cwd_handle) == 48);
static_assert(offsetof(ProcessInitPackage, capabilities_ptr) == 56);
static_assert(offsetof(ProcessInitPackage, argc) == 72);
static_assert(offsetof(ProcessInitPackage, envp) == 88);
static_assert(offsetof(ProcessInitPackage, root_rights) == 96);
static_assert(offsetof(ProcessInitPackage, cwd_descendant_rights) == 99);
static_assert(offsetof(ProcessInitPackage, startup_ptr) == 104);
static_assert(offsetof(ProcessInitPackage, startup_len) == 112);
static_assert(offsetof(ProcessInitPackage, notifications_handle) == 120);
static_assert(offsetof(ProcessInitPackage, task_group_handle) == 128);
static_assert(sizeof(ProcessInitPackage) == 136);

static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_Local) == 0);
static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_MemPool) == 9);
static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_Socket) == 10);
static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_Portal) == 11);
static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_SetEvent) == 15);
static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_Volume) == 16);
static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_TaskGroup) == 17);
static_assert(offsetof(Invocation, local) == 8);
static_assert(offsetof(Invocation, proc) == 8);
static_assert(offsetof(Invocation, set_event) == 8);

static_assert(static_cast<unsigned>(LocalOp::Tag::LocalOp_Sleep) == 6);
static_assert(static_cast<unsigned>(LocalOp::Tag::LocalOp_CreateTaskGroup) == 8);
static_assert(offsetof(TaskGroupOp, signal) == 8);
static_assert(offsetof(TaskGroupOp, assign) == 8);
static_assert(sizeof(TaskGroupInfo) == 24);
static_assert(offsetof(TaskGroupInfo, leader) == 8);
static_assert(offsetof(LocalOp, get_real_time) == 8);
static_assert(offsetof(LocalOp::LocalOp_CreatePortal_Body, max_rights) == 8);

static_assert(static_cast<unsigned>(DirectoryOp::Tag::DirectoryOp_ViewPath) == 15);
static_assert(offsetof(DirectoryOp::DirectoryOp_OpenTyped_Body, expected) == 28);
static_assert(offsetof(DirectoryOp::DirectoryOp_OpenDirectory_Body, descendant_rights) == 25);
static_assert(offsetof(DirectoryOp::DirectoryOp_OpenBeneath_Body, descendant_rights) == 17);
static_assert(offsetof(DirectoryOp::DirectoryOp_EditPath_Body, edit) == 24);
static_assert(offsetof(DirectoryOp::DirectoryOp_RenamePath_Body, to_len) == 32);
static_assert(static_cast<unsigned>(DirectoryOp::Tag::DirectoryOp_OpenAny) == 16);
static_assert(offsetof(DirectoryOp::DirectoryOp_OpenAny_Body, accept) == 24);
static_assert(offsetof(DirectoryOp::DirectoryOp_OpenAny_Body, rights) == 25);
static_assert(offsetof(DirectoryOp::DirectoryOp_OpenAny_Body, directory_descendants) == 28);
static_assert(sizeof(FsStats) == 64);
static_assert(offsetof(FsStats, block_size) == 48);
static_assert(offsetof(FsStats, filesystem_kind) == 56);
static_assert(offsetof(FsStats, flags) == 60);
static_assert(static_cast<unsigned>(FileOp::Tag::FileOp_FilesystemStat) == 13);
static_assert(static_cast<unsigned>(FileOp::Tag::FileOp_SetTimes) == 14);
static_assert(offsetof(FileOp, set_times) == 8);
static_assert(offsetof(FileOp::FileOp_SetTimes_Body, modified_time_ns) == 24);

static_assert(static_cast<unsigned>(ProcOp::Tag::ProcOp_SpawnThread) == 3);
static_assert(static_cast<unsigned>(ProcOp::Tag::ProcOp_Exit) == 10);
static_assert(offsetof(ProcOp, spawn_thread) == 8);
static_assert(offsetof(ProcOp::ProcOp_SpawnThread_Body, priority) == 24);
static_assert(offsetof(ProcOp::ProcOp_InsertHandle_Body, descendant_rights) == 9);
static_assert(static_cast<unsigned>(ProcOp::Tag::ProcOp_ClaimNotifications) == 9);
static_assert(static_cast<unsigned>(ProcOp::Tag::ProcOp_Abort) == 11);
static_assert(offsetof(ProcOp, claim_notifications) == 8);
static_assert(static_cast<unsigned>(ProcOp::Tag::ProcOp_Execute) == 12);
static_assert(offsetof(ProcOp, execute) == 8);
static_assert(offsetof(ProcOp::ProcOp_Execute_Body, report) == 56);
static_assert(offsetof(ProcOp::ProcOp_Execute_Body, env_buffer_len) == 104);
static_assert(offsetof(ProcOp::ProcOp_Execute_Body, caught) == 112);
static_assert(offsetof(ProcOp::ProcOp_Execute_Body, startup_len) == 128);
static_assert(static_cast<unsigned>(NotificationOp::Tag::NotificationOp_SetMask) == 1);
static_assert(offsetof(NotificationOp, set_mask) == 8);
static_assert(static_cast<unsigned>(ProcTermReason::Aborted) == 5);
static_assert(static_cast<unsigned>(ThreadOp::ThreadOp_Join) == 1);

static_assert(sizeof(ProcManOp) == 200);
static_assert(offsetof(ProcManOp, spawn) == 8);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, root_rights) == 32);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, root_descendant_rights) == 33);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, cwd_handle) == 40);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, cwd_descendant_rights) == 49);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, source) == 56);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, sink) == 64);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, report) == 72);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, credentials) == 80);
static_assert(offsetof(SpawnCredentials, user) == 4);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, capabilities_ptr) == 88);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, env_buffer_len) == 128);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, start_suspended) == 136);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, has_descendant_grants) == 137);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, pool) == 144);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, interpreter) == 152);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, startup_ptr) == 160);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, startup_len) == 168);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, task_group) == 176);
static_assert(offsetof(ProcManOp::ProcManOp_Spawn_Body, caught) == 184);
static_assert(offsetof(ProcManOp::ProcManOp_List_Body, sink) == 16);

static_assert(offsetof(SocketOp::SocketOp_PublishPacket_Body, display_ptr) == 8);
static_assert(static_cast<unsigned>(PortalOp::Tag::PortalOp_AcceptWithDescendants) == 5);
static_assert(offsetof(PortalOp::PortalOp_Connect_Body, requested_rights) == 8);
static_assert(offsetof(PortalOp::PortalOp_OfferWithDescendants_Body, max_descendant_rights) == 9);

static_assert(sizeof(WaitItem) == 16);
static_assert(offsetof(WaitItem, pending) == 12);
static_assert(static_cast<unsigned>(WaitOp::Tag::WaitOp_ManyTimed) == 2);
static_assert(offsetof(WaitOp::WaitOp_ManyTimed_Body, timeout_ns) == 16);

static_assert(offsetof(VolumeOp::VolumeOp_ExportSubtreeForUser_Body, user) == 26);

static_assert(sizeof(SysInfoSnapshot) == 376);
static_assert(offsetof(SysInfoSnapshot, uptime_ns) == 32);
static_assert(offsetof(SysInfoSnapshot, kernel_name) == 72);
static_assert(sizeof(InfoOp) == 24);
static_assert(offsetof(InfoOp, get_snapshot) == 8);
