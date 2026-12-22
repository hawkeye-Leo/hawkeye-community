#pragma once

#ifdef WIN32
#ifndef PAGE_SIZE
#define PAGE_SIZE   4096
#endif
#endif

#ifndef PAGE_SIZE
#define PAGE_SIZE   4096
#endif

#define IOCTL_GET_KERNEL_VA_MEMORY_REGION       CTL_CODE(FILE_DEVICE_UNKNOWN, 10, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_READ_PROCESS_PAGE                 CTL_CODE(FILE_DEVICE_UNKNOWN, 11, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_MODULE_PATH_BY_PID            CTL_CODE(FILE_DEVICE_UNKNOWN, 12, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CHECK_VALID_HWND                  CTL_CODE(FILE_DEVICE_UNKNOWN, 13, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_IGUARD_PIT_SCAN                   CTL_CODE(FILE_DEVICE_UNKNOWN, 14, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_VIRTUAL_ADDRESS_PTE           CTL_CODE(FILE_DEVICE_UNKNOWN, 15, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_OPEN_PROCESS_HANDLE               CTL_CODE(FILE_DEVICE_UNKNOWN, 16, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_VIRTUAL_ADDRESS_PFN           CTL_CODE(FILE_DEVICE_UNKNOWN, 17, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_USERMODE_CALLBACK_INIT            CTL_CODE(FILE_DEVICE_UNKNOWN, 18, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_USERMODE_CALLBACK_CALL6           CTL_CODE(FILE_DEVICE_UNKNOWN, 19, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ETW_TI_SET_PPL                    CTL_CODE(FILE_DEVICE_UNKNOWN, 20, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CCOMPOSITION_CREATE               CTL_CODE(FILE_DEVICE_UNKNOWN, 21, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CCOMPOSITION_HOOK                 CTL_CODE(FILE_DEVICE_UNKNOWN, 22, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CCOMPOSITION_UNHOOK               CTL_CODE(FILE_DEVICE_UNKNOWN, 23, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CCOMMU2_INIT                      CTL_CODE(FILE_DEVICE_UNKNOWN, 24, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _ETW_TI_PPL_REQUEST
{
	ULONG  pid;
	UCHAR  enable;
	UCHAR  reserved[3];
} ETW_TI_PPL_REQUEST, *PETW_TI_PPL_REQUEST;

/*
 * !commu -init experiment: create a DWM composition surface object in kernel
 * context (NtCreateCompositionSurfaceHandle found by pattern in dxgkrnl.sys),
 * then hand the surface handle back to the calling process. The handle stays
 * open on purpose: later steps of the hidden-communication experiment reuse it
 * for the vtable-clone hook.
 */
typedef struct _CCOMPOSITION_CREATE_RESULT
{
	ULONG64 surfaceHandle;      /* user-mode surface handle (valid in the caller process) */
	ULONG64 objSurface;         /* kernel DxgkCompositionObject address                  */
	ULONG64 innerThisPtr;       /* inner object pointer at +0x10 (Win10 17134: +0x8)     */
	ULONG64 innerVftable0;      /* inner object vftable[0], the IsValid slot             */
	UCHAR   errCode;            /* 0 = success, see CCOMPOSITION_ERR_*                   */
	UCHAR   reserved[3];
	LONG    status;             /* NTSTATUS of the failing step                          */
} CCOMPOSITION_CREATE_RESULT, *PCCOMPOSITION_CREATE_RESULT;

#define CCOMPOSITION_ERR_NONE             0
#define CCOMPOSITION_ERR_PATTERN_MISSING  1
#define CCOMPOSITION_ERR_CREATE_FAILED    2
#define CCOMPOSITION_ERR_REF_FAILED       3
#define CCOMPOSITION_HOOK_ERR_NOT_INIT    4   /* !commu -init not run first (no object state in kernel) */
#define CCOMPOSITION_HOOK_ERR_BAD_OBJECT  5   /* outer+0x10 no longer points at the init-time inner object */
#define CCOMPOSITION_HOOK_ERR_ALLOC       6   /* clone object / clone vftable pool allocation failed */
#define CCOMPOSITION_HOOK_ERR_ALREADY     7   /* already hooked, repeated -hook rejected */
#define CCOMPOSITION_UNHOOK_ERR_NOT_HOOKED 8  /* not hooked, -unhook is a no-op */
#define CCOMPOSITION_HOOK_ERR_SLOT0_MISMATCH 9
/* Original slot0 is not the expected mov eax,1 / ret (B8 01 00 00 00 C3):
 * dxgkrnl build drift — vftable[0] is no longer the validation stub.
 * Hook is refused to avoid hijacking the wrong function. */

/*
 * !commu -hook experiment (step 2, port of PIPI HookCComposition clone part):
 * clone the inner composition object + its vftable, repoint outer+0x10 to the
 * clone, and place the kernel hook into clone vftable[0]. Data-only: neither
 * the original object nor the original vtable is ever modified.
 */
typedef struct _CCOMPOSITION_HOOK_RESULT
{
	ULONG64 cloneObject;        /* clone of the inner object (outer+0x10 now points here) */
	ULONG64 cloneVtable;        /* clone of the vftable, slot0 = hook function            */
	ULONG64 origSlot0;          /* original IsValid (the mov eax,1 / ret stub)            */
	ULONG64 hookFn;             /* kernel hook address (kCFG-whitelisted)                 */
	UCHAR   errCode;            /* 0 = success, see CCOMPOSITION_*_ERR_*                  */
	UCHAR   reserved[3];
	LONG    status;             /* NTSTATUS of the failing step                           */
} CCOMPOSITION_HOOK_RESULT, *PCCOMPOSITION_HOOK_RESULT;

typedef struct _CCOMPOSITION_UNHOOK_RESULT
{
	UCHAR errCode;              /* 0 = success, see CCOMPOSITION_*_ERR_*                  */
	UCHAR reserved[3];
	LONG  status;
} CCOMPOSITION_UNHOOK_RESULT, *PCCOMPOSITION_UNHOOK_RESULT;

/*
 * Stack packet for the !commu -fire minimal closed loop. The user-mode stub
 * parks this struct on the thread stack right under the syscall, the kernel
 * hook reaches it through TrapFrame->Rsp and writes statusOut back.
 * Must stay in sync with the Qt-side mirror in Hawkeye.cpp.
 */
typedef struct _CCOMMU_TEST_PACKET
{
	ULONG64 luidOut;            /* written by the legit NtValidate path (outer+0x18), 0 when hook dispatched */
	ULONG64 markerIn;           /* user fills, kernel reads it as the payload proof                          */
	ULONG64 statusOut;          /* kernel writes CCOMMU_TEST_PACKET_MARKER_DONE here on dispatch             */
} CCOMMU_TEST_PACKET, *PCCOMMU_TEST_PACKET;

#define CCOMMU_MAGIC                 0x646165446B776148ULL  /* ASCII "HawkDead", the channel identifier   */
#define CCOMMU_TEST_PACKET_MARKER_DONE 0xC0DEFADEULL        /* kernel -> user "dispatch happened" marker  */

/*
 * !commu2 experiment: allocate ONE 4KB contiguous page in the kernel, stamp
 * CCOMMU2_MAGIC at offset 0, then enable the Owner (U/S, bit 2) on the WHOLE
 * page-table walk. The leaf PTE/PDE/PDPTE live in the shared kernel tables
 * (one flip = global), while each process keeps its own PML4 copy, so the
 * PML4E is flipped per process: -init without pid covers the caller, -init
 * -pid:<pid> attaches the target and flips its own copy. The page is created
 * once; later -init calls reuse it (no second allocation). No restore on
 * purpose -- one leaked page is fine for this exploration.
 */
typedef struct _CCOMMU2_INIT_RESULT
{
	ULONG64 va;             /* kernel VA of the allocated page                    */
	ULONG64 pa;             /* physical address of the page                       */
	ULONG64 pteAddress;     /* self-mapped VA of the leaf PTE (shared tables)     */
	ULONG64 pteBefore;      /* leaf PTE before the flip (filled on creation only) */
	ULONG64 pteAfter;       /* leaf PTE after the flip  (filled on creation only) */
	ULONG64 pdeAddress;     /* self-mapped VA of the PDE                          */
	ULONG64 pdeBefore;      /* PDE  before the flip (filled on creation only)     */
	ULONG64 pdeAfter;       /* PDE  after the flip  (filled on creation only)     */
	ULONG64 pdptAddress;    /* self-mapped VA of the PDPTE                        */
	ULONG64 pdptBefore;     /* PDPTE before the flip (filled on creation only)    */
	ULONG64 pdptAfter;      /* PDPTE after the flip  (filled on creation only)    */
	ULONG64 pml4Address;    /* self-map VA of the PML4E flipped by THIS call (per-process copy) */
	ULONG64 pml4Before;     /* PML4E before the flip                              */
	ULONG64 pml4After;      /* PML4E after the flip                               */
	ULONG   targetPid;      /* in/out: caller passes -pid (0 = caller process); kernel echoes it back */
	ULONG   pageReused;     /* kernel sets 1 when the page already existed and was reused */
	UCHAR   errCode;        /* 0 = success, see CCOMMU2_ERR_*                     */
	UCHAR   reserved[3];
	LONG    status;         /* NTSTATUS of the failing step                       */
} CCOMMU2_INIT_RESULT, *PCCOMMU2_INIT_RESULT;

#define CCOMMU2_ERR_NONE          0
#define CCOMMU2_ERR_ALLOC         1   /* MmAllocateContiguousMemory returned NULL   */
#define CCOMMU2_ERR_PTE_BASE      2   /* g_PteBase not resolved                     */
#define CCOMMU2_ERR_PTE_STATE     3   /* leaf PTE not present                       */
#define CCOMMU2_ERR_PARENT_STATE  4   /* a parent entry (PDE/PDPTE/PML4E) unreadable */
#define CCOMMU2_ERR_PID           5   /* PsLookupProcessByProcessId failed for -pid */

#define CCOMMU2_MAGIC           0x324554506B776148ULL  /* ASCII "HawkPTE2", stamped at page offset 0 */

#define MAX_SAMPLE_TID        65536 * 2

typedef struct _KERNEL_VA_REGION
{
	DWORD64    va;
	ULONG      mRegion;
	ULONG      regionValue;
	DWORD64    pteMType;
	DWORD64    pfnMType;
	DWORD64    imageMType;
	DWORD64    stackMType;
	DWORD64    sectionMType;
	DWORD64    unusedMType;
	DWORD64    nonpagedMType;
	DWORD64    pagedMType;
	DWORD64    systemMType;
	DWORD64    specialPoolPagedMType;
} KERNEL_VA_REGION, *PKERNEL_VA_REGION;

#define VA_PTE_ENTRY_TYPE_PTE 1
#define VA_PTE_ENTRY_TYPE_PDE 2

typedef struct _GET_VIRTUAL_ADDRESS_PTE
{
	ULONG   pid;
	DWORD64 va;
	DWORD64 pteData;
	DWORD64 entryAddress;
	UCHAR   errCode;
	UCHAR   entryType;
	UCHAR   reserved[6];
} GET_VIRTUAL_ADDRESS_PTE, * PGET_VIRTUAL_ADDRESS_PTE;

#define VA_PFN_DATA_SIZE 0x30

#define VA_PFN_ERR_NONE            0
#define VA_PFN_ERR_SUCCESS         1
#define VA_PFN_ERR_BASE_UNAVAILABLE 2
#define VA_PFN_ERR_PTE_NOT_FOUND   3
#define VA_PFN_ERR_PTE_INVALID     4
#define VA_PFN_ERR_PFN_READ_FAILED 5

typedef struct _GET_VIRTUAL_ADDRESS_PFN
{
	ULONG   pid;
	DWORD64 va;
	DWORD64 pteData;
	DWORD64 entryAddress;
	ULONG64 pfnNumber;
	DWORD64 pfnEntryAddress;
	UCHAR   pfnData[VA_PFN_DATA_SIZE];
	UCHAR   entryType;
	UCHAR   errCode;
	UCHAR   reserved[6];
} GET_VIRTUAL_ADDRESS_PFN, * PGET_VIRTUAL_ADDRESS_PFN;

typedef struct _OPEN_PROCESS_HANDLE
{
	ULONG   pid;
	ULONG   desiredAccess;
	ULONG64 processHandle;
	UCHAR   errCode;
	UCHAR   reserved[3];
	LONG    status;
} OPEN_PROCESS_HANDLE, * POPEN_PROCESS_HANDLE;

typedef struct _READ_MEMORY_PAGES
{
	ULONG  pid;
	DWORD64    va;
	UCHAR  readMethod;
	UCHAR  reserved[3];
	UCHAR  page[PAGE_SIZE];
	ULONG  bytesRead;
	UCHAR  errStep;
	LONG    status;
} READ_MEMORY_PAGES, * PREAD_MEMORY_PAGES;

#define READ_KERNEL_METHOD_MMCOPY       0
#define READ_KERNEL_METHOD_PTE_REMAP    1
#define READ_KERNEL_METHOD_MAP_IO       2

#define READ_PAGE_ERR_LOOKUP_FAILED     1
#define READ_PAGE_ERR_USER_ACCESS       2
#define READ_PAGE_ERR_VA_RANGE          4
#define READ_PAGE_ERR_PHYS_INVALID      10
#define READ_PAGE_ERR_PHYS_NO_PA        11
#define READ_PAGE_ERR_PHYS_COPY         12
#define READ_PAGE_ERR_PTE_BASE          13
#define READ_PAGE_ERR_PTE_LOOKUP        14
#define READ_PAGE_ERR_PTE_INVALID       15
#define READ_PAGE_ERR_PTE_REMAP         16
#define READ_PAGE_ERR_MAP_IO            17

typedef struct _GET_MODULE_PATH
{
	ULONG  pid;
	DWORD64  va;
	UCHAR   image;
	WCHAR  path[512];
	WCHAR  temp[512];
} GET_MODULE_PATH, * PGET_MODULE_PATH;

typedef struct _CHECK_VALID_HWND
{
	ULONG   hwnd;
	ULONG   isValid;
	DWORD64 tagWnd;
	ULONG   reserved1;
	ULONG   reserved2;
	UCHAR   errCode;
} CHECK_VALID_HWND, * PCHECK_VALID_HWND;

#define MAX_IGUARD_PIT_HITS  16384

typedef struct _IGUARD_PIT_HIT
{
	DWORD64 pitAddr;
	DWORD64 pitData;
	ULONG   mRegion;
	ULONG   regionValue;
} IGUARD_PIT_HIT, * PIGUARD_PIT_HIT;

typedef struct _IGUARD_PIT_SCAN
{
	DWORD64 sysBase;
	DWORD64 sysEnd;
	ULONG   hitCount;
	UCHAR   errCode;
	UCHAR   reserved[3];
	IGUARD_PIT_HIT hits[MAX_IGUARD_PIT_HITS];
} IGUARD_PIT_SCAN, * PIGUARD_PIT_SCAN;

#ifndef STATUS_HAWK_NO_MIGETSYSTEMREGION
#define STATUS_HAWK_NO_MIGETSYSTEMREGION  ((NTSTATUS)0xC0010201L)
#define STATUS_HAWK_NO_PTE_BASE           ((NTSTATUS)0xC0010202L)
#define STATUS_HAWK_NO_PFN_BASE           ((NTSTATUS)0xC0010203L)
#endif

#define HAWK_COMPAT_REF_MIGETSYSTEMREGION "HAWK-COMPAT-0201"
#define HAWK_COMPAT_REF_PTE_BASE          "HAWK-COMPAT-0202"
#define HAWK_COMPAT_REF_PFN_BASE          "HAWK-COMPAT-0203"

typedef struct _USERMODE_CALLBACK_INIT
{
    ULONG64 landingStub;
    ULONG64 postCallRoutine;
    UCHAR   errCode;
    UCHAR   reserved[3];
    LONG    status;
    ULONG64 kvaShadowEnabled;
    ULONG64 stackGsOffset;
    ULONG64 kernelStackTop;
    ULONG64 kernelStackControl;
    ULONG64 kernelStackLimit;
} USERMODE_CALLBACK_INIT, *PUSERMODE_CALLBACK_INIT;

typedef struct _USERMODE_CALLBACK_CALL6
{
    ULONG64 targetFunction;
    ULONG64 arg1;
    ULONG64 arg2;
    ULONG64 arg3;
    ULONG64 arg4;
    ULONG64 arg5;
    ULONG64 arg6;
    ULONG64 returnValue;
    ULONG64 userSyntheticStack;
    UCHAR   errCode;
    UCHAR   reserved[3];
    LONG    status;
} USERMODE_CALLBACK_CALL6, *PUSERMODE_CALLBACK_CALL6;

#define USERMODE_CALLBACK_CALL6_ERR_NOT_READY     1
#define USERMODE_CALLBACK_CALL6_ERR_BAD_PARAMETER 2
#define USERMODE_CALLBACK_CALL6_ERR_STACK_WRITE   3

/*
 * !draw_test experiment: draw a red rectangle on the Hawkeye main window (GDI).
 * Function pointers are resolved via GetProcAddress in user mode:
 * GetDC/ReleaseDC from user32, all others from gdi32.
 */
typedef struct _DRAW_TEST_GDI_REQUEST
{
    ULONG64 hwnd;
    ULONG64 pfnGetDC;
    ULONG64 pfnReleaseDC;
    ULONG64 pfnCreatePen;
    ULONG64 pfnSelectObject;
    ULONG64 pfnRectangle;
    ULONG64 pfnDeleteObject;
    LONG    left;
    LONG    top;
    LONG    right;
    LONG    bottom;
    ULONG   penWidth;
    ULONG   colorRef;
    UCHAR   errCode;
    UCHAR   reserved[3];
    LONG    status;
    ULONG64 lastGdiResult;
} DRAW_TEST_GDI_REQUEST, *PDRAW_TEST_GDI_REQUEST;

#define DRAW_TEST_ERR_NOT_INITIALIZED   1
#define DRAW_TEST_ERR_BAD_PARAMETER     2
#define DRAW_TEST_ERR_GETDC             10
#define DRAW_TEST_ERR_CREATEPEN         11
#define DRAW_TEST_ERR_CREATEBRUSH       12

/*
 * User-mode PEB / KernelCallbackTable snapshot for !draw_test debugging.
 * Matches ntdll KiUserCallbackDispatcher: PEB = gs:[0x60], table = [PEB+0x58].
 */
typedef struct _CALLBACK_PEB_DEBUG
{
    ULONG processId;
    ULONG64 tebSelf;
    ULONG64 peb;
    ULONG64 kernelCallbackTable;
    ULONG64 tableEntry0;
    ULONG64 tableEntry2;
    ULONG64 kiUserCallbackDispatcher;
    ULONG64 kiUserCallForwarder;
} CALLBACK_PEB_DEBUG, *PCALLBACK_PEB_DEBUG;
