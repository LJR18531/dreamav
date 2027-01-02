/*
 * DreamAVApiGuard 内核态 API 拦截驱动 ABI（1.6.0，wire layout 与 1.5.0 相同）。
 *
 * 本驱动只使用微软公开支持的内核回调进行 API 级拦截与内核 Hook：
 *   - ObRegisterCallbacks：进程/线程句柄创建与复制（NtOpenProcess / NtOpenThread
 *     等价路径，可在句柄返回给调用方前按规则剥离危险访问权限）；
 *   - CmRegisterCallbackEx：注册表写入/删除/创建/重命名/安全描述符/恢复、
 *     装载/卸载/替换/保存（RegLoadKey / RegUnLoadKey / RegReplaceKey /
 *     RegSaveKey）生命周期 Hook，以及 1.6.0 新增的只读查询/枚举 Hook
 *     （RegQueryKey / RegQueryValueKey / RegEnumerateKey / RegEnumerateValueKey，
 *     仅当规则显式包含 query_key/query_value/enumerate_key/enumerate_value 位时
 *     才解析路径与匹配，缺少查询规则时回调立即返回避免读热路径开销）；
 *   - PsSetCreateProcessNotifyRoutineEx：进程创建（CreateProcess / NtCreateUserProcess）；
 *   - 1.4.0 PsSetLoadImageNotifyRoutine：系统级映像加载 Hook（内核驱动映像与
 *     用户态模块加载，规则类型 kernel_image，仅记录不可拒绝）；
 *   - 1.4.0 PsSetCreateThreadNotifyRoutine：系统级线程创建 Hook（识别跨进程
 *     远程线程创建，规则类型 thread_create，仅记录不可拒绝；进程/线程句柄
 *     打开路径仍由 ObRegisterCallbacks 在句柄返回前剥离/阻断）。
 *
 * 不修改 SSDT、KiServiceTable、ntoskrnl 代码或内核只读页，不绕过
 * PatchGuard/HVCI。
 *
 * 1.2.0 多租户隔离：
 *   - 两个租户 owner：0 = DreamAV 主程序（系统租户），1 = 合作加载器（合作租户）；
 *   - 每个租户拥有独立的规则子集、模式、锚点 PID 与 64 条事件环；底层共享
 *     512 条规则/128 条事件的总容量，任一租户的 SET_RULES 仅替换自己的规则，
 *     CLEAR_RULES/CLEAR_EVENTS 仅清理自己的子集，池满时返回资源不足而不驱逐
 *     另一租户规则；
 *   - 1.8.0 将共享规则池从 256 扩展到 512：单租户上限 480 条，至少为另一租户
 *     保留 32 条规则槽位（MAX_RULES - MAX_OWNER_RULES = 32）；DreamAV 系统
 *     租户规则由主程序 apiguard_rulepack.py 维护并上传，合作租户可使用剩余
 *     槽位且最多个 480 条；驱动按租户/类型索引规则，避免逐条扫描无关规则；
 *   - Flags 低 8 位 = OwnerId（0..MAX_OWNERS-1），高位必须为 0；
 *   - 规则 OwnerId 由驱动按输入 Flags 强制写入，调用方传入 0 或同租户值均可；
 *   - 事件 Flags 高 8 位（>>8）编码所属 OwnerId；
 *   - 驱动不内置任何规则；主程序内置系统规则由主程序自己上传到 owner 0。
 *
 * 固定 wire layout 必须与 dreamav/r0/api_guard_client.py 保持一致。
 */
#pragma once

#define DREAMAV_APIG_DEVICE_NAME L"\\Device\\DreamAVApiGuard"
#define DREAMAV_APIG_SYMLINK_NAME L"\\DosDevices\\DreamAVApiGuard"
#define DREAMAV_APIG_ABI_VERSION 1u
/* 0x00MMmmpp：1.8.1（ABI 1；1.8.1 将租户规则压缩时的重叠拷贝改为
 * RtlMoveMemory（kernel-safe overlap），并修复 RegNtPreCreateKeyEx 相对路径
 * RootObject 补全与线程对象访问掩码语义映射（APC/令牌句柄防护），wire layout
 * 与 1.8.0 完全一致；
 * 1.8.0 将规则池从 256 扩展到 512、单租户上限 480、每租户保留 32 槽，wire
 * layout 中 SET_RULES/GET_RULES 随 MAX_RULES 扩大为 675848 字节。1.7.2 起
 * process_create 规则按完整 CommandLine UNICODE_STRING 长度匹配；1.7.3 起
 * 通配匹配中规则的反斜杠 '\' 同时匹配正斜杠 '/'，正斜杠开关/URL 模式保持
 * 只匹配 '/'；事件输出仍保持 260 字符有界字段） */
#define DREAMAV_APIG_DRIVER_VERSION 0x00010801u
#define DREAMAV_APIG_MAX_RULES 512u
#define DREAMAV_APIG_RESERVED_RULES 32u
#define DREAMAV_APIG_MAX_OWNER_RULES (DREAMAV_APIG_MAX_RULES - DREAMAV_APIG_RESERVED_RULES)
#define DREAMAV_APIG_MAX_EVENTS 128u
#define DREAMAV_APIG_MAX_OWNERS 2u
#define DREAMAV_APIG_EVENTS_PER_OWNER 64u
#define DREAMAV_APIG_EVENT_BATCH 16u
#define DREAMAV_APIG_MAX_PATTERN 260u
#define DREAMAV_APIG_MAX_VALUE 128u

/* 租户（owner） */
#define DREAMAV_APIG_OWNER_SYSTEM 0u
#define DREAMAV_APIG_OWNER_PARTNER 1u
#define DREAMAV_APIG_OWNER_MASK 0xFFu

/* 规则类型 */
#define DREAMAV_APIG_RULE_PROCESS_ACCESS 1u
#define DREAMAV_APIG_RULE_REGISTRY 2u
#define DREAMAV_APIG_RULE_PROCESS_CREATE 3u
#define DREAMAV_APIG_RULE_KERNEL_IMAGE 4u
#define DREAMAV_APIG_RULE_THREAD_CREATE 5u

/* 规则动作 */
#define DREAMAV_APIG_ACTION_MONITOR 1u
#define DREAMAV_APIG_ACTION_BLOCK 2u

/* 每个租户独立的拦截模式 */
#define DREAMAV_APIG_MODE_MONITOR 0u
#define DREAMAV_APIG_MODE_BLOCK 1u

/* process_access operations */
#define DREAMAV_APIG_PROC_OP_CREATE 0x1u
#define DREAMAV_APIG_PROC_OP_DUPLICATE 0x2u
#define DREAMAV_APIG_PROC_OP_ALL 0x3u

/* registry operations */
#define DREAMAV_APIG_REG_OP_SET_VALUE 0x1u
#define DREAMAV_APIG_REG_OP_DELETE_VALUE 0x2u
#define DREAMAV_APIG_REG_OP_CREATE_KEY 0x4u
#define DREAMAV_APIG_REG_OP_DELETE_KEY 0x8u
#define DREAMAV_APIG_REG_OP_RENAME_KEY 0x10u
#define DREAMAV_APIG_REG_OP_SET_SECURITY 0x20u
#define DREAMAV_APIG_REG_OP_RESTORE 0x40u
#define DREAMAV_APIG_REG_OP_LOAD_KEY 0x80u
#define DREAMAV_APIG_REG_OP_UNLOAD_KEY 0x100u
#define DREAMAV_APIG_REG_OP_REPLACE_KEY 0x200u
#define DREAMAV_APIG_REG_OP_SAVE_KEY 0x400u
/* "all" 保持 1.5/1.6 语义：仅覆盖写入/生命周期操作（0x7FF），不隐式包含只读
 * 查询/打开/安全描述符查询，也不包含 1.7 新增的键元数据写入，避免已有宽规则
 * 在注册表读热路径产生事件风暴；新操作必须显式声明。 */
#define DREAMAV_APIG_REG_OP_ALL 0x7FFu
/* 1.6.0：只读查询/枚举操作位 */
#define DREAMAV_APIG_REG_OP_QUERY_KEY 0x800u
#define DREAMAV_APIG_REG_OP_QUERY_VALUE 0x1000u
#define DREAMAV_APIG_REG_OP_ENUMERATE_KEY 0x2000u
#define DREAMAV_APIG_REG_OP_ENUMERATE_VALUE 0x4000u
#define DREAMAV_APIG_REG_OP_QUERY_MASK 0x7800u
/* 1.7.0：打开键（含期望访问权限）/ 键元数据写入 / 安全描述符查询 */
#define DREAMAV_APIG_REG_OP_OPEN_KEY 0x8000u
#define DREAMAV_APIG_REG_OP_SET_INFORMATION_KEY 0x10000u
#define DREAMAV_APIG_REG_OP_QUERY_SECURITY 0x20000u
/* 只读审计位集合：只要没有规则声明其中任意一位，驱动在读/打开/查询安全描述符
 * 热路径上直接返回，不做路径解析与规则扫描。 */
#define DREAMAV_APIG_REG_OP_READ_AUDIT_MASK \
    (DREAMAV_APIG_REG_OP_QUERY_MASK | DREAMAV_APIG_REG_OP_OPEN_KEY | \
     DREAMAV_APIG_REG_OP_QUERY_SECURITY)
#define DREAMAV_APIG_REG_OP_VALID_MASK \
    (DREAMAV_APIG_REG_OP_ALL | DREAMAV_APIG_REG_OP_SET_INFORMATION_KEY | \
     DREAMAV_APIG_REG_OP_READ_AUDIT_MASK)

/* process_access 默认剥离的访问位（与 DreamAVKernel 的 Ob 允许集合一致） */
#define DREAMAV_APIG_PROC_STRIP_MASK 0x00001FFBu
#define DREAMAV_APIG_THREAD_STRIP_MASK 0x000007B3u

/* 线程对象语义映射：process_access 规则掩码按进程访问位定义。注入掩码
 * （0x2A/0x6A/0x7A）为避免放行 PROCESS_VM_READ 而通常不含 0x10，但线程
 * 访问位 0x10 是 THREAD_SET_CONTEXT，正好是 NtOpenThread + APC 注入所需；
 * 0x40 在进程上是 DUP_HANDLE，在线程上也不存在同一数值语义，映射为线程
 * 令牌/模拟权限，避免仅凭线程句柄绕过核心进程保护。 */
#define DREAMAV_APIG_PROC_DUP_HANDLE 0x00000040u
#define DREAMAV_APIG_PROC_INJECTION_MASK \
    (0x00000002u | 0x00000008u | 0x00000020u | DREAMAV_APIG_PROC_DUP_HANDLE)
#define DREAMAV_APIG_THREAD_SET_CONTEXT 0x00000010u
#define DREAMAV_APIG_THREAD_TOKEN_RIGHTS \
    (0x00000080u | 0x00000100u | 0x00000200u)

/* kernel_image operations */
#define DREAMAV_APIG_IMAGE_OP_LOAD 0x1u
#define DREAMAV_APIG_IMAGE_OP_ALL 0x1u

/* thread_create operations */
#define DREAMAV_APIG_THREAD_OP_CREATE 0x1u
#define DREAMAV_APIG_THREAD_OP_ALL 0x1u

/* 事件标志；高 8 位（Flags >> 8）为 OwnerId */
#define DREAMAV_APIG_EVENT_FLAG_WOULD_BLOCK 0x1u
#define DREAMAV_APIG_EVENT_FLAG_THREAD_TARGET 0x2u
#define DREAMAV_APIG_EVENT_FLAG_DUPLICATE 0x4u
#define DREAMAV_APIG_EVENT_OWNER_SHIFT 8u
#define DREAMAV_APIG_EVENT_OWNER_MASK 0xFF00u

/* 回调注册位图（DREAMAV_APIG_VERSION.CallbackMask / STATUS.CallbackMask） */
#define DREAMAV_APIG_CB_PROCESS_HANDLE 0x1u
#define DREAMAV_APIG_CB_THREAD_HANDLE 0x2u
#define DREAMAV_APIG_CB_REGISTRY 0x4u
#define DREAMAV_APIG_CB_PROCESS_CREATE 0x8u
#define DREAMAV_APIG_CB_IMAGE_LOAD 0x10u
#define DREAMAV_APIG_CB_THREAD_CREATE 0x20u

#define DREAMAV_APIG_CTL_BASE 0x880u
#define DREAMAV_APIG_IOCTL_GET_VERSION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 0, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_APIG_IOCTL_GET_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 1, METHOD_BUFFERED, FILE_READ_DATA)
#define DREAMAV_APIG_IOCTL_SET_MODE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 2, METHOD_BUFFERED, \
             FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_APIG_IOCTL_SET_RULES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 3, METHOD_BUFFERED, \
             FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_APIG_IOCTL_GET_RULES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 4, METHOD_BUFFERED, \
             FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_APIG_IOCTL_CLEAR_RULES \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 5, METHOD_BUFFERED, \
             FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_APIG_IOCTL_GET_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 6, METHOD_BUFFERED, \
             FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_APIG_IOCTL_CLEAR_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 7, METHOD_BUFFERED, \
             FILE_READ_DATA | FILE_WRITE_DATA)
#define DREAMAV_APIG_IOCTL_SET_ANCHOR \
    CTL_CODE(FILE_DEVICE_UNKNOWN, DREAMAV_APIG_CTL_BASE + 8, METHOD_BUFFERED, \
             FILE_READ_DATA | FILE_WRITE_DATA)

typedef struct _DREAMAV_APIG_VERSION {
    ULONG AbiVersion;
    ULONG DriverVersion;
    ULONG MaxRules;
    ULONG MaxEvents;
    ULONG EventBatch;
    ULONG CallbackMask;
    ULONG MaxOwners;        /* 1.2.0；1.1.0 客户端读取为 Reserved0 */
    ULONG EventsPerOwner;   /* 1.2.0；1.1.0 客户端读取为 Reserved1 */
} DREAMAV_APIG_VERSION, *PDREAMAV_APIG_VERSION;

typedef struct _DREAMAV_APIG_STATUS {
    ULONG AbiVersion;
    ULONG DriverVersion;
    ULONG Enabled;
    ULONG Mode;             /* 租户视图：该租户模式；全局视图：任一租户 block 即 block */
    ULONG RuleCount;        /* 租户视图：该租户规则数；全局视图：总规则数 */
    ULONG RuleGeneration;
    ULONG ProcessRuleCount;
    ULONG RegistryRuleCount;
    ULONG ProcessCreateRuleCount;
    ULONG EventCount;
    ULONG EventCapacity;    /* 租户视图 64；全局视图 128 */
    ULONG EventDropped;
    ULONG ProcessAccessChecks;
    ULONG ProcessAccessBlocked;
    ULONG RegistryChecks;
    ULONG RegistryBlocked;
    ULONG ProcessCreateChecks;
    ULONG ProcessCreateBlocked;
    ULONG CallbackMask;
    ULONG AnchorPid;        /* 租户视图：该租户锚点；全局视图：系统租户锚点 */
    ULONG LastError;
    ULONG BlockOwnerMask;   /* bit N = owner N 处于 block 模式 */
} DREAMAV_APIG_STATUS, *PDREAMAV_APIG_STATUS;

typedef struct _DREAMAV_APIG_RULE {
    ULONG Type;
    ULONG Action;
    ULONG Operations;
    ULONG AccessMask;
    ULONG Flags;
    ULONG OwnerId;          /* 输入 0 或本租户 OwnerId；驱动强制写入并回读 */
    WCHAR Caller[DREAMAV_APIG_MAX_PATTERN];
    WCHAR Target[DREAMAV_APIG_MAX_PATTERN];
    WCHAR Value[DREAMAV_APIG_MAX_VALUE];
} DREAMAV_APIG_RULE, *PDREAMAV_APIG_RULE;

typedef struct _DREAMAV_APIG_SET_RULES_INPUT {
    ULONG Count;
    ULONG Flags;            /* 低 8 位 OwnerId */
    DREAMAV_APIG_RULE Rules[DREAMAV_APIG_MAX_RULES];
} DREAMAV_APIG_SET_RULES_INPUT, *PDREAMAV_APIG_SET_RULES_INPUT;

typedef struct _DREAMAV_APIG_GET_RULES_OUTPUT {
    ULONG Count;
    ULONG Generation;
    DREAMAV_APIG_RULE Rules[DREAMAV_APIG_MAX_RULES];
} DREAMAV_APIG_GET_RULES_OUTPUT, *PDREAMAV_APIG_GET_RULES_OUTPUT;

typedef struct _DREAMAV_APIG_OWNER_INPUT {
    ULONG OwnerId;
    ULONG Flags;            /* 必须为 0 */
} DREAMAV_APIG_OWNER_INPUT, *PDREAMAV_APIG_OWNER_INPUT;

typedef struct _DREAMAV_APIG_MODE_INPUT {
    ULONG Mode;
    ULONG Flags;            /* 低 8 位 OwnerId */
} DREAMAV_APIG_MODE_INPUT, *PDREAMAV_APIG_MODE_INPUT;

typedef struct _DREAMAV_APIG_ANCHOR_INPUT {
    ULONG ProcessId;
    ULONG Flags;            /* 低 8 位 OwnerId */
} DREAMAV_APIG_ANCHOR_INPUT, *PDREAMAV_APIG_ANCHOR_INPUT;

typedef struct _DREAMAV_APIG_EVENT {
    LARGE_INTEGER Timestamp;
    ULONG Type;
    ULONG Action;
    ULONG Operation;
    ULONG RuleIndex;        /* 该租户规则子集内的本地索引（0 起） */
    ULONG CallerPid;
    ULONG TargetPid;
    ULONG OriginalAccess;
    ULONG AppliedAccess;
    ULONG ResultStatus;
    ULONG Flags;            /* 低 8 位事件标志；高 8 位 OwnerId */
    WCHAR Caller[DREAMAV_APIG_MAX_PATTERN];
    WCHAR Target[DREAMAV_APIG_MAX_PATTERN];
    WCHAR Extra[DREAMAV_APIG_MAX_PATTERN];
} DREAMAV_APIG_EVENT, *PDREAMAV_APIG_EVENT;

typedef struct _DREAMAV_APIG_EVENTS_INPUT {
    ULONG Limit;
    ULONG Flags;            /* 低 8 位 OwnerId */
} DREAMAV_APIG_EVENTS_INPUT, *PDREAMAV_APIG_EVENTS_INPUT;

typedef struct _DREAMAV_APIG_EVENTS_OUTPUT {
    ULONG Count;
    ULONG Dropped;
    DREAMAV_APIG_EVENT Events[DREAMAV_APIG_EVENT_BATCH];
} DREAMAV_APIG_EVENTS_OUTPUT, *PDREAMAV_APIG_EVENTS_OUTPUT;