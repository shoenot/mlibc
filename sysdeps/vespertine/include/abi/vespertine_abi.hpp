#pragma once
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <abi/flags.hpp>
#include <abi-bits/termios.h>
#include <new>

using HandleID = uintptr_t;
using UserID = uint32_t;

constexpr static const uintptr_t AT_VESPERTINE_INITPKG = 0x6fff0001;

constexpr static const uintptr_t VESPER_MAGIC = 0xc001ca75; // cool cats

constexpr static const uintptr_t TAG_ARG_FILE_0 = 4096;

constexpr static const uintptr_t TAG_ARG_FILE_1 = 4097;

using CapabilityID = uintptr_t;

constexpr static const CapabilityID CAP_LOGGER = 8192;

constexpr static const CapabilityID CAP_CLOCK = 8193;

constexpr static const CapabilityID CAP_PROCMAN = 8194;

constexpr static const CapabilityID CAP_SOCKFAC = 8195;

constexpr static const CapabilityID CAP_PORTAL_FACTORY = 8196;

constexpr static const CapabilityID CAP_FRAMEBUFFER = 8197;

constexpr static const CapabilityID CAP_LOG_READER = 8198;

constexpr static const CapabilityID CAP_SERIAL_WRITE = 8199;

constexpr static const CapabilityID CAP_LIBC = 8200;

constexpr static const CapabilityID CAP_LAUNCHER_CONNECT = 8448;

constexpr static const CapabilityID CAP_SYSINFO = 0x2009;

constexpr static const CapabilityID CAP_VREG_CONNECT = 8449;

constexpr static const CapabilityID CAP_AUTH_CONNECT = 8450;

constexpr static const CapabilityID CAP_APP_TERMCTRL = 12288;

constexpr static const UserID SYSTEM_USER = 0;

struct CapabilityGrant {
    HandleID id;
    AccessRights rights;
    CapabilityID capability;
};

struct ProcessInitPackage {
    HandleID root_handle;
    HandleID self_handle;
    HandleID source_handle;
    HandleID sink_handle;
    HandleID memory_pool_handle;
    HandleID cwd_handle;
    CapabilityGrant *capabilities_ptr;
    uintptr_t capabilities_len;
    uintptr_t argc;
    const char **argv;
    const char **envp;
};

static_assert(offsetof(CapabilityGrant, capability) == 16);
static_assert(sizeof(CapabilityGrant) == 24);
static_assert(offsetof(ProcessInitPackage, root_handle) == 0);
static_assert(offsetof(ProcessInitPackage, self_handle) == 8);
static_assert(offsetof(ProcessInitPackage, capabilities_ptr) == 48);
static_assert(offsetof(ProcessInitPackage, capabilities_len) == 56);
static_assert(offsetof(ProcessInitPackage, argc) == 64);
static_assert(sizeof(ProcessInitPackage) == 88);

struct alignas(8) PacketHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t packet_flags;
    uint32_t packet_type;
    uint32_t payload_len;
    uint32_t reserved;
    uint32_t _pad;
};

enum class PacketType : uint32_t {
    Error = 0,
    DirEntry = 1,
    ProcessInfo = 2,
    MemoryInfo = 3,
    HandleInfo = 4,
    SystemLog = 5,
    Termios = 201,
    TermSize = 202,
    TermCommand = 203,
    TermCursorPos = 204,
    Value = 1000,
    RecordSchema = 1001,
    RecordPresentation = 1002,
    StreamEnd = 1003,
    ShellError = 1004,
    StreamIntent = 1005,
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
    UnknownSyscall = 41,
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
};

struct FileStat {
    uint32_t object_type;
    uint32_t mode;
    uint32_t user;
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

enum class ProcState { Running, Terminating, Terminated, Suspended };
enum class ProcTermReason { None, Exited, Terminated, Faulted, TerminatedBySignal };

struct ProcInfo {
    uintptr_t pid;
    UserID user;
    uint16_t name_len;
    uint16_t reserved;
    uint8_t name[128];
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


enum vespertine_std_handle {
    VESPERTINE_HANDLE_ROOT = 0,
    VESPERTINE_HANDLE_SELF = 1,
    VESPERTINE_HANDLE_SOURCE = 2,
    VESPERTINE_HANDLE_SINK = 3,
    VESPERTINE_HANDLE_MEMORY_POOL = 4,
    VESPERTINE_HANDLE_CWD = 5,
};

enum class ThreadOp {
  ThreadOp_Kill,
  ThreadOp_Join,
  ThreadOp_GetID,
};

struct ChannelOp {
  enum class Tag {
    ChannelOp_PushSmall,
    ChannelOp_PushLarge,
    ChannelOp_Pull,
  };

  struct ChannelOp_PushSmall_Body {
    uint8_t data[64];
    uint8_t len;
  };

  struct ChannelOp_PushLarge_Body {
    HandleID vmo_handle;
    uintptr_t offset;
    uintptr_t len;
  };

  struct ChannelOp_Pull_Body {
    uintptr_t buffer_ptr;
  };

  Tag tag;
  union {
    ChannelOp_PushSmall_Body push_small;
    ChannelOp_PushLarge_Body push_large;
    ChannelOp_Pull_Body pull;
  };
};

struct DirectoryOp {
  enum class Tag {
    DirectoryOp_Link,
    DirectoryOp_Unlink,
    DirectoryOp_Lookup,
    DirectoryOp_List,
    DirectoryOp_CreateFile,
    DirectoryOp_CreateDir,
    DirectoryOp_Resolve,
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

  Tag tag;
  union {
    DirectoryOp_Link_Body link;
    DirectoryOp_Unlink_Body unlink;
    DirectoryOp_Lookup_Body lookup;
    DirectoryOp_List_Body list;
    DirectoryOp_CreateFile_Body create_file;
    DirectoryOp_CreateDir_Body create_dir;
    DirectoryOp_Resolve_Body resolve;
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
    uint32_t whence;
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
    ProcOp_GetMonotonicTime,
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

  struct ProcOp_Exit_Body {
    uint32_t code;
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
    ProcOp_Exit_Body exit;
  };
};

struct SpawnCredentials {
  enum class Tag {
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
  enum class Tag {
    ProcManOp_Spawn,
    ProcManOp_List,
    ProcManOp_Open,
  };

  struct ProcManOp_Spawn_Body {
    uintptr_t name_ptr;
    uintptr_t name_len;
    HandleID exec_handle;
    HandleID root_handle;
    AccessRights root_rights;
    HandleID cwd_handle;
    AccessRights cwd_rights;
    HandleID source;
    HandleID sink;
    SpawnCredentials credentials;
    uintptr_t capabilities_ptr;
    uintptr_t capabilities_len;
    uintptr_t args_buffer_ptr;
    uintptr_t args_buffer_len;
    uintptr_t env_buffer_ptr;
    uintptr_t env_buffer_len;
    bool start_suspended;
  };

  struct ProcManOp_List_Body {
    uintptr_t offset;
    HandleID sink;
  };

  struct ProcManOp_Open_Body {
    uintptr_t pid;
    AccessRights rights;
  };

  Tag tag;
  union {
    ProcManOp_Spawn_Body spawn;
    ProcManOp_List_Body list;
    ProcManOp_Open_Body open;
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

struct BrokerOp {
  enum class Tag {
    BrokerOp_Request,
  };

  struct BrokerOp_Request_Body {
    CapabilityID capability;
    AccessRights requested_rights;
  };

  Tag tag;
  union {
    BrokerOp_Request_Body request;
  };
};

struct MemPoolOp {
  enum class Tag {
    MemPoolOp_AllocateVmo,
    MemPoolOp_CreateSubPool,
    MemPoolOp_RequestExpansion,
    MemPoolOp_CreateIoQueue,
    MemPoolOp_CreateEvent,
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

struct ClockOp {
  enum class Tag {
    ClockOp_GetTimestamp,
    ClockOp_Sleep,
  };

  struct ClockOp_GetTimestamp_Body {
    uintptr_t s_ptr;
    uintptr_t ns_ptr;
  };

  struct ClockOp_Sleep_Body {
    uintptr_t ns;
  };

  Tag tag;
  union {
    ClockOp_GetTimestamp_Body get_timestamp;
    ClockOp_Sleep_Body sleep;
  };
};

struct SocketOp {
  enum class Tag {
    SocketOp_Create,
    SocketOp_SetNB,
    SocketOp_SetReadPolicy,
    SocketOp_TryRead,
  };

  struct SocketOp_Create_Body {
    HandleID sourceproc;
    HandleID sinkproc;
  };

  struct SocketOp_SetNB_Body {
    bool nb;
  };

  struct SocketOp_SetReadPolicy_Body {
    uintptr_t min;
    uintptr_t timeout_ds;
  };

  struct SocketOp_TryRead_Body {
    uintptr_t buffer_ptr;
    uintptr_t len;
  };

  Tag tag;
  union {
    SocketOp_Create_Body create;
    SocketOp_SetNB_Body set_nb;
    SocketOp_SetReadPolicy_Body set_read_policy;
    SocketOp_TryRead_Body try_read;
  };
};

struct PortalOp {
  enum class Tag {
    PortalOp_Create,
    PortalOp_Offer,
    PortalOp_Accept,
    PortalOp_Revoke,
  };

  struct PortalOp_Create_Body {
    CapabilityID capability;
    AccessRights max_rights;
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

  Tag tag;
  union {
    PortalOp_Create_Body create;
    PortalOp_Offer_Body offer;
    PortalOp_Accept_Body accept;
    PortalOp_Revoke_Body revoke;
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

  struct WaitOp_ManyUntil_Body {
    uintptr_t items_ptr;
    uintptr_t count;
    uintptr_t deadline_ns;
  };

  struct WaitOp_ManyTimed_Body {
    uintptr_t items_ptr;
    uintptr_t count;
    uintptr_t timeout_ns;
  };

  Tag tag;
  union {
    WaitOp_One_Body one;
    WaitOp_Many_Body many;
    WaitOp_ManyTimed_Body many_timed;
    WaitOp_ManyUntil_Body many_until;
  };
};

enum class NotificationOp {
  NotificationOp_TakeNotification,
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

struct Invocation {
  enum class Tag {
    Invocation_Ping,
    Invocation_Info,
    Invocation_Channel,
    Invocation_Directory,
    Invocation_File,
    Invocation_Vmo,
    Invocation_Proc,
    Invocation_Thread,
    Invocation_ProcessManager,
    Invocation_MemoryManager,
    Invocation_Broker,
    Invocation_MemPool,
    Invocation_Clock,
    Invocation_Socket,
    Invocation_Portal,
    Invocation_Wait,
    Invocation_Notification,
    Invocation_IoQueue,
    Invocation_SetEvent,
  };

  struct Invocation_Info_Body {
      InfoOp _0;
  };

  struct Invocation_Channel_Body {
    ChannelOp _0;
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

  struct Invocation_Broker_Body {
    BrokerOp _0;
  };

  struct Invocation_MemPool_Body {
    MemPoolOp _0;
  };

  struct Invocation_Clock_Body {
    ClockOp _0;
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

  struct Invocation_SetEvent_Body {
    Signal signals;
  };

  struct Invocation_IoQueue_Body {
    IoQueueOp _0;
  };

  Tag tag;
  union {
    Invocation_Info_Body info;
    Invocation_Channel_Body channel;
    Invocation_Directory_Body directory;
    Invocation_File_Body file;
    Invocation_Vmo_Body vmo;
    Invocation_Proc_Body proc;
    Invocation_Thread_Body thread;
    Invocation_ProcessManager_Body process_manager;
    Invocation_MemoryManager_Body memory_manager;
    Invocation_Broker_Body broker;
    Invocation_MemPool_Body mem_pool;
    Invocation_Clock_Body clock;
    Invocation_Socket_Body socket;
    Invocation_Portal_Body portal;
    Invocation_Wait_Body wait;
    Invocation_Notification_Body notification;
    Invocation_IoQueue_Body io_queue;
    Invocation_SetEvent_Body set_event;
  };
};

// Keep these in sync with lib/vespertine-abi/src/wire.rs.
static_assert(sizeof(Invocation) == 152);
static_assert(offsetof(Invocation, proc) == 8);
static_assert(offsetof(Invocation, thread) == 8);
static_assert(offsetof(Invocation, wait) == 8);
static_assert(sizeof(WaitItem) == 16);
static_assert(offsetof(WaitItem, pending) == 12);
static_assert(offsetof(WaitOp, many_timed) == 8);
static_assert(offsetof(WaitOp::WaitOp_ManyTimed_Body, timeout_ns) == 16);
static_assert(static_cast<unsigned>(WaitOp::Tag::WaitOp_ManyTimed) == 2);
static_assert(offsetof(ProcOp, spawn_thread) == 8);
static_assert(offsetof(ProcOp::ProcOp_SpawnThread_Body, entry) == 0);
static_assert(offsetof(ProcOp::ProcOp_SpawnThread_Body, arg) == 8);
static_assert(offsetof(ProcOp::ProcOp_SpawnThread_Body, stack_size) == 16);
static_assert(offsetof(ProcOp::ProcOp_SpawnThread_Body, priority) == 24);
static_assert(static_cast<unsigned>(ProcOp::Tag::ProcOp_SpawnThread) == 3);
static_assert(static_cast<unsigned>(ProcOp::Tag::ProcOp_Exit) == 10);
static_assert(static_cast<unsigned>(ThreadOp::ThreadOp_Join) == 1);
static_assert(sizeof(SysInfoSnapshot) == 360);
static_assert(offsetof(SysInfoSnapshot, uptime_ns) == 32);
static_assert(offsetof(SysInfoSnapshot, kernel_name) == 56);
static_assert(sizeof(InfoOp) == 24);
static_assert(offsetof(InfoOp, get_snapshot) == 8);
static_assert(offsetof(InfoOp::InfoOp_GetSnapshot_Body, len) == 8);
static_assert(offsetof(Invocation, info) == 8);
static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_Channel) == 2);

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

struct TermCommand {
  enum class Tag {
    TermCommand_SetTermios,
    TermCommand_GetTermios,
    TermCommand_GetWindowSize,
    TermCommand_GetCursorPosition,
    TermCommand_Clear,
  };

  struct TermCommand_SetTermios_Body {
    Termios _0;
  };

  Tag tag;
  union {
    TermCommand_SetTermios_Body set_termios;
  };
};

static_assert(offsetof(Invocation, set_event) == 8);
static_assert(static_cast<unsigned>(Invocation::Tag::Invocation_SetEvent) == 18);
