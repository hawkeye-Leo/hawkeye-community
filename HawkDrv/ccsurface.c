#include "ccsurface.h"
#include "feature.h"
#include "utils.h"
#include "HawkMain.h"
#include <ntifs.h>
#include <intrin.h>

/*
 * ==== Win11 offset constants (PIPI source values, pending WinDbg dt check;
 * all used read-only: a wrong value just misses the magic and the hook falls
 * back transparently, no side effects) ====
 * How to verify:
 *   dt nt!_KPCR CurrentThread            -> expected +0x188
 *   dt nt!_KTHREAD TrapFrame             -> expected +0x090
 *   dt nt!_KTRAP_FRAME Rsp               -> expected +0x180
 * If any differs, patch the macros below only; the hook logic stays untouched.
 */
#define KPCR_CURRENT_THREAD_GS_OFFSET          0x188
#define KTHREAD_TRAPFRAME_OFFSET               0x090
#define KTRAP_FRAME_RSP_OFFSET                 0x180

/*
 * User stack layout at trigger time (the instant the syscall instruction
 * executes, tf->Rsp = user RSP):
 *   [tf->Rsp + 0x28] = CCOMMU_MAGIC (channel identifier, ASCII "HawkDead")
 *   [tf->Rsp + 0x30] = CCOMMU_TEST_PACKET* (packet pointer, stack-passed)
 */
#define HOOK_STACK_MAGIC_SLOT                  0x28
#define HOOK_STACK_PACKET_SLOT                 0x30

/* Clone sizes, kept identical to PIPI (inner object 0x100, vftable 0x800) */
#define HOOK_CLONE_OBJECT_SIZE                 0x100
#define HOOK_CLONE_VTABLE_SIZE                 0x800

/* Slot on the outer DxgkCompositionObject pointing to the inner object
 * (verified against live memory on the test machine) */
#define OUTER_OBJECT_INNER_SLOT                0x10

/*
 * NtCreateCompositionSurfaceHandle prologue in dxgkrnl.sys .text.
 * Manually re-derived for the test machine's dxgkrnl build (original PIPI
 * pattern was for an older Win10 build):
 *     48 89 5C 24 08 48 89 74 24 10 41 56 48 83 EC 60
 * NOTE: build-specific. If HawkFindPatternInModule misses on a different
 * Windows build, re-derive the prologue and update the string below, and keep
 * the inner-object offset (currently 0x10, Win10 17134 used 0x8) in sync with
 * DxgkCompositionObject::ResolveHandle.
 */
static const char kCompositionCreatePattern[] =
	"48 89 5C 24 08 48 89 74 24 10 41 56 48 83 EC 60";

/*
 * Matches the original call form: fn(0, 3, &out). First parameter is reserved,
 * 3 is the composition surface access mask.
 */
typedef NTSTATUS (*HawkNtCreateCompositionSurfaceHandleFn)(
	ULONG64 reserved,
	ACCESS_MASK desiredAccess,
	PHANDLE surfaceHandle);

/*
 * Expected original slot0 content (confirmed via live WinDbg on the test
 * machine):
 *   B8 01 00 00 00   mov eax, 1
 *   C3               ret
 * Byte-compared before -hook; a mismatch means the dxgkrnl build drifted and
 * vftable[0] is no longer the validate stub, so hooking is refused.
 */
static const UCHAR kExpectedSlot0Code[6] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };

/*
 * ==== kernel-side state for -init / -hook ====
 * Each -init overwrites the state with the newest object (older objects leak
 * by design, their handles stay open; acceptable for the experiment);
 * -hook / -unhook operate on the object created by the latest -init only.
 */
static PVOID g_ObjSurface = NULL;       /* outer DxgkCompositionObject                */
static PVOID g_InnerThisPtr = NULL;     /* original inner object (outer+0x10 value)   */
static HANDLE g_SurfaceHandle = NULL;   /* surface handle (left open on purpose)      */
static PVOID g_CloneObject = NULL;      /* cloned inner object (outer+0x10 -> here)   */
static PVOID g_CloneVtable = NULL;      /* cloned vftable (slot0 = HkCompositionIsValid) */
static PVOID g_OrigSlot0Fn = NULL;      /* original IsValid address (mov eax,1 / ret) */
static BOOLEAN g_Hooked = FALSE;

static BOOLEAN HkCompositionIsValid(PVOID thisPtr);

/*
 * The dxgkrnl Nt routine probes its output pointer when the calling thread's
 * PreviousMode is UserMode, which is always the case for an IOCTL caller, so
 * the handle must land in user-mode memory instead of kernel pool (same trick
 * as the original UAlloc buffer). Allocate one small buffer in the current
 * process (IOCTL context = caller process), call, read back, free.
 */
static NTSTATUS CallCreateSurfaceViaUserBuffer(
	HawkNtCreateCompositionSurfaceHandleFn createFn,
	PHANDLE outHandle)
{
	NTSTATUS status;
	PVOID userBuffer = NULL;
	SIZE_T bufferSize = 0x100;
	HANDLE processHandle = ZwCurrentProcess();

	status = ZwAllocateVirtualMemory(
		processHandle,
		&userBuffer,
		0,
		&bufferSize,
		MEM_COMMIT | MEM_RESERVE,
		PAGE_READWRITE);
	if (!NT_SUCCESS(status))
	{
		return status;
	}

	*(PHANDLE)userBuffer = NULL;
	status = createFn(0, 3, (PHANDLE)userBuffer);
	if (NT_SUCCESS(status))
	{
		*outHandle = *(PHANDLE)userBuffer;
	}

	SIZE_T freeSize = 0;
	ZwFreeVirtualMemory(processHandle, &userBuffer, &freeSize, MEM_RELEASE);
	return status;
}

BOOLEAN HawkCreateCompositionSurface(CCOMPOSITION_CREATE_RESULT* result)
{
	ULONG_PTR createFnAddress;
	HawkNtCreateCompositionSurfaceHandleFn createFn;
	HANDLE surfaceHandle = NULL;
	NTSTATUS status;
	PVOID objSurface = NULL;
	PVOID innerThisPtr = NULL;
	ULONG64 innerVftable0 = 0;
	ULONG_PTR innerObjectSlot;

	if (result == NULL)
	{
		return FALSE;
	}

	result->surfaceHandle = 0;
	result->objSurface = 0;
	result->innerThisPtr = 0;
	result->innerVftable0 = 0;
	result->errCode = CCOMPOSITION_ERR_NONE;
	result->status = STATUS_SUCCESS;

	createFnAddress = HawkFindPatternInModule("dxgkrnl.sys", ".text", kCompositionCreatePattern);
	if (createFnAddress == 0)
	{
		result->errCode = CCOMPOSITION_ERR_PATTERN_MISSING;
		result->status = STATUS_NOT_FOUND;
		DBG_PRINT("ccsurface: NtCreateCompositionSurfaceHandle pattern not found in dxgkrnl.sys .text");
		return FALSE;
	}
	createFn = (HawkNtCreateCompositionSurfaceHandleFn)createFnAddress;
	DBG_PRINT("ccsurface: NtCreateCompositionSurfaceHandle: %p", (PVOID)createFnAddress);

	status = CallCreateSurfaceViaUserBuffer(createFn, &surfaceHandle);
	if (!NT_SUCCESS(status) || surfaceHandle == NULL)
	{
		result->errCode = CCOMPOSITION_ERR_CREATE_FAILED;
		result->status = status;
		DBG_PRINT("ccsurface: create failed, status=0x%llx", (ULONG64)status);
		return FALSE;
	}
	result->surfaceHandle = (ULONG64)surfaceHandle;
	DBG_PRINT("ccsurface: SurfaceHandle: %p", (PVOID)surfaceHandle);

	status = ObReferenceObjectByHandle(surfaceHandle, 0, NULL, KernelMode, &objSurface, NULL);
	if (!NT_SUCCESS(status) || objSurface == NULL)
	{
		result->errCode = CCOMPOSITION_ERR_REF_FAILED;
		result->status = status;
		DBG_PRINT("ccsurface: ObReferenceObjectByHandle failed, status=0x%llx", (ULONG64)status);
		return FALSE;
	}
	result->objSurface = (ULONG64)objSurface;
	DBG_PRINT("ccsurface: ObjSurface: %p", objSurface);

	/*
	 * Probe only (no write yet). See DxgkCompositionObject::ResolveHandle:
	 * +0x10 points to the inner object whose vftable[0] is IsValid. The actual
	 * vtable-clone hook lands in a later step of the experiment.
	 */
	innerObjectSlot = (ULONG_PTR)objSurface + 0x10;
	if (MmIsAddressValid((PVOID)innerObjectSlot))
	{
		innerThisPtr = *(PVOID*)innerObjectSlot;
		if (innerThisPtr != NULL && MmIsAddressValid(*(PVOID*)innerThisPtr))
		{
			innerVftable0 = *(ULONG64*)innerThisPtr;
		}
	}
	result->innerThisPtr = (ULONG64)innerThisPtr;
	result->innerVftable0 = innerVftable0;
	DBG_PRINT("ccsurface: InnerThisPtr: %p InnerVftable0: %llx", innerThisPtr, innerVftable0);

	/*
	 * Persist the object state for -hook / -unhook. The handle stays open (the
	 * object stays alive through the handle's reference count); only our own
	 * reference is released here.
	 */
	g_ObjSurface = objSurface;
	g_InnerThisPtr = innerThisPtr;
	g_SurfaceHandle = surfaceHandle;

	ObDereferenceObject(objSurface);
	return TRUE;
}

VOID HawkIoctlCCompositionCreate(PIRP Irp)
{
	CCOMPOSITION_CREATE_RESULT* result;

	result = (CCOMPOSITION_CREATE_RESULT*)(Irp->AssociatedIrp.SystemBuffer);
	if (result == NULL)
	{
		HawkIoctlComplete(Irp, STATUS_UNSUCCESSFUL, 0);
		return;
	}

	RtlZeroMemory(result, sizeof(CCOMPOSITION_CREATE_RESULT));
	HawkCreateCompositionSurface(result);

	Irp->IoStatus.Status = STATUS_SUCCESS;
	Irp->IoStatus.Information = sizeof(CCOMPOSITION_CREATE_RESULT);
	HawkIoctlComplete(Irp, Irp->IoStatus.Status, (ULONG)Irp->IoStatus.Information);
}

/*
 * Current thread's TrapFrame: gs:[0x188] yields the KTHREAD
 * (KPCR.CurrentThread), then the TrapFrame is read by offset. When a syscall
 * traps, the CPU stores the user RSP/RIP here; the hook uses tf->Rsp to get
 * back onto the triggering thread's user stack.
 */
static PKTRAP_FRAME HkGetTrapFrame(VOID)
{
	PKTHREAD thread = (PKTHREAD)__readgsqword(KPCR_CURRENT_THREAD_GS_OFFSET);
	if (thread == NULL)
	{
		return NULL;
	}
	return *(PKTRAP_FRAME*)((ULONG_PTR)thread + KTHREAD_TRAPFRAME_OFFSET);
}

/*
 * Minimal closed-loop dispatch: read/write the packet on the triggering
 * thread's stack directly. No APC masking on purpose -- preemption, scheduler
 * round-trips and APC attach all self-heal (KeStackAttachProcess and
 * KeUnstackDetachProcess are strictly paired, so by the time the APC routine
 * returns, CR3 is restored), and this dispatch has no page faults and no
 * yield points, hence nothing to protect against. If a future dispatcher
 * grows into arbitrary user-memory access (page faults become possible),
 * consider wrapping it with KeRaiseIrql(APC_LEVEL) then.
 */
static VOID HkDispatchTestPacket(ULONG64 packetPtr)
{
	__try
	{
		PCCOMMU_TEST_PACKET packet = (PCCOMMU_TEST_PACKET)packetPtr;
		packet->statusOut = CCOMMU_TEST_PACKET_MARKER_DONE;
		DBG_PRINT("ccsurface: dispatched! marker=0x%llx", (ULONG64)packet->markerIn);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
	}
}

/*
 * Vftable slot0 hook (called by NtValidateCompositionSurfaceHandle through
 * guard_dispatch_icall, return value checked with cmp eax,1).
 *   magic hit    -> dispatch and return FALSE (the syscall fails cleanly,
 *                   results travel through the stack packet)
 *   magic missed -> return TRUE, exactly what the original stub
 *                   (mov eax,1 / ret) does; fully transparent to the system
 * kCFG note: this project does not enable /guard:cf, so the driver carries no
 * CFG metadata and the loader marks the whole image as valid indirect-call
 * targets; the hook address passes guard_dispatch_icall by default.
 */
static BOOLEAN HkCompositionIsValid(PVOID thisPtr)
{
	PKTRAP_FRAME trapFrame;
	ULONG64 userRsp;
	ULONG64 magic = 0;
	ULONG64 packetPtr = 0;
	BOOLEAN readOk = FALSE;

	UNREFERENCED_PARAMETER(thisPtr);

	trapFrame = HkGetTrapFrame();
	if (trapFrame != NULL)
	{
		userRsp = *(ULONG64*)((ULONG_PTR)trapFrame + KTRAP_FRAME_RSP_OFFSET);
		if (userRsp != 0)
		{
			__try
			{
				magic = *(ULONG64*)(userRsp + HOOK_STACK_MAGIC_SLOT);
				packetPtr = *(ULONG64*)(userRsp + HOOK_STACK_PACKET_SLOT);
				readOk = TRUE;
			}
			__except (EXCEPTION_EXECUTE_HANDLER)
			{
				readOk = FALSE;
			}
		}
	}

	if (readOk && magic == CCOMMU_MAGIC && packetPtr != 0)
	{
		HkDispatchTestPacket(packetPtr);
		return FALSE;
	}

	/* Equivalent to the original mov eax,1 / ret stub, which was verified
	 * byte-exact before hooking; calling it adds nothing. */
	return TRUE;
}

/*
 * !commu -hook: clone the inner object + its vftable, swap slot0 for the hook,
 * repoint outer+0x10 to the clone. Data-only modification throughout: the
 * original object and the original vftable are never touched, and DWM's own
 * call paths (not going through +0x10) are completely unaffected.
 */
BOOLEAN HawkCCommuHook(CCOMPOSITION_HOOK_RESULT* result)
{
	PVOID origVtable;
	PVOID origSlot0;

	if (result == NULL)
	{
		return FALSE;
	}

	result->cloneObject = 0;
	result->cloneVtable = 0;
	result->origSlot0 = 0;
	result->hookFn = 0;
	result->errCode = CCOMPOSITION_ERR_NONE;
	result->status = STATUS_SUCCESS;

	if (g_Hooked)
	{
		result->errCode = CCOMPOSITION_HOOK_ERR_ALREADY;
		result->status = STATUS_ALREADY_REGISTERED;
		DBG_PRINT("ccsurface: hook already installed");
		return FALSE;
	}
	if (g_ObjSurface == NULL || g_InnerThisPtr == NULL)
	{
		result->errCode = CCOMPOSITION_HOOK_ERR_NOT_INIT;
		result->status = STATUS_UNSUCCESSFUL;
		DBG_PRINT("ccsurface: run !commu -init first");
		return FALSE;
	}
	if (*(PVOID*)((ULONG_PTR)g_ObjSurface + OUTER_OBJECT_INNER_SLOT) != g_InnerThisPtr)
	{
		result->errCode = CCOMPOSITION_HOOK_ERR_BAD_OBJECT;
		result->status = STATUS_UNSUCCESSFUL;
		DBG_PRINT("ccsurface: outer+0x10 no longer points at the init-time inner object");
		return FALSE;
	}

	/*
	 * Slot validation: the original slot0 must still be mov eax,1 / ret
	 * (B8 01 00 00 00 C3). A mismatch means the dxgkrnl build drifted and
	 * vftable[0] is no longer the validate stub -- hooking it would hijack
	 * the wrong function.
	 */
	origVtable = *(PVOID*)g_InnerThisPtr;
	origSlot0 = (origVtable != NULL && MmIsAddressValid(origVtable)) ? *(PVOID*)origVtable : NULL;
	if (origSlot0 == NULL || !MmIsAddressValid(origSlot0) ||
		RtlCompareMemory(origSlot0, kExpectedSlot0Code, sizeof(kExpectedSlot0Code)) != sizeof(kExpectedSlot0Code))
	{
		result->errCode = CCOMPOSITION_HOOK_ERR_SLOT0_MISMATCH;
		result->status = STATUS_UNSUCCESSFUL;
		DBG_PRINT("ccsurface: slot0 mismatch. origVtable=%p origSlot0=%p (expected B8 01 00 00 00 C3)",
			origVtable, origSlot0);
		return FALSE;
	}

	g_CloneObject = ExAllocatePoolWithTag(NonPagedPool, HOOK_CLONE_OBJECT_SIZE, HAWK_POOL_TAG);
	g_CloneVtable = ExAllocatePoolWithTag(NonPagedPool, HOOK_CLONE_VTABLE_SIZE, HAWK_POOL_TAG);
	if (g_CloneObject == NULL || g_CloneVtable == NULL)
	{
		if (g_CloneObject) { ExFreePoolWithTag(g_CloneObject, HAWK_POOL_TAG); g_CloneObject = NULL; }
		if (g_CloneVtable) { ExFreePoolWithTag(g_CloneVtable, HAWK_POOL_TAG); g_CloneVtable = NULL; }
		result->errCode = CCOMPOSITION_HOOK_ERR_ALLOC;
		result->status = STATUS_INSUFFICIENT_RESOURCES;
		DBG_PRINT("ccsurface: clone allocation failed");
		return FALSE;
	}

	RtlCopyMemory(g_CloneObject, g_InnerThisPtr, HOOK_CLONE_OBJECT_SIZE);
	RtlCopyMemory(g_CloneVtable, origVtable, HOOK_CLONE_VTABLE_SIZE);
	g_OrigSlot0Fn = origSlot0;

	/* Assemble the clone: vtable pointer -> cloned vftable, slot0 -> hook */
	*(PVOID*)g_CloneObject = g_CloneVtable;
	*(PVOID*)g_CloneVtable = (PVOID)HkCompositionIsValid;

	/* The single data modification: exactly one qword at outer+0x10 */
	*(PVOID*)((ULONG_PTR)g_ObjSurface + OUTER_OBJECT_INNER_SLOT) = g_CloneObject;
	g_Hooked = TRUE;

	result->cloneObject = (ULONG64)g_CloneObject;
	result->cloneVtable = (ULONG64)g_CloneVtable;
	result->origSlot0 = (ULONG64)g_OrigSlot0Fn;
	result->hookFn = (ULONG64)HkCompositionIsValid;
	DBG_PRINT("ccsurface: hook installed. clone=%p vtable=%p origSlot0=%p hook=%p",
		g_CloneObject, g_CloneVtable, g_OrigSlot0Fn, (PVOID)HkCompositionIsValid);
	return TRUE;
}

/*
 * !commu -unhook: restore outer+0x10 and free the cloned object + vftable.
 */
BOOLEAN HawkCCommuUnhook(CCOMPOSITION_UNHOOK_RESULT* result)
{
	if (result == NULL)
	{
		return FALSE;
	}

	result->errCode = CCOMPOSITION_ERR_NONE;
	result->status = STATUS_SUCCESS;

	if (!g_Hooked || g_CloneObject == NULL || g_CloneVtable == NULL)
	{
		result->errCode = CCOMPOSITION_UNHOOK_ERR_NOT_HOOKED;
		result->status = STATUS_UNSUCCESSFUL;
		DBG_PRINT("ccsurface: nothing to unhook");
		return FALSE;
	}

	*(PVOID*)((ULONG_PTR)g_ObjSurface + OUTER_OBJECT_INNER_SLOT) = g_InnerThisPtr;
	g_Hooked = FALSE;
	g_OrigSlot0Fn = NULL;

	ExFreePoolWithTag(g_CloneObject, HAWK_POOL_TAG);
	ExFreePoolWithTag(g_CloneVtable, HAWK_POOL_TAG);
	g_CloneObject = NULL;
	g_CloneVtable = NULL;

	DBG_PRINT("ccsurface: unhooked, outer+0x10 restored");
	return TRUE;
}

VOID HawkIoctlCCompositionHook(PIRP Irp)
{
	CCOMPOSITION_HOOK_RESULT* result;

	result = (CCOMPOSITION_HOOK_RESULT*)(Irp->AssociatedIrp.SystemBuffer);
	if (result == NULL)
	{
		HawkIoctlComplete(Irp, STATUS_UNSUCCESSFUL, 0);
		return;
	}

	RtlZeroMemory(result, sizeof(CCOMPOSITION_HOOK_RESULT));
	HawkCCommuHook(result);

	Irp->IoStatus.Status = STATUS_SUCCESS;
	Irp->IoStatus.Information = sizeof(CCOMPOSITION_HOOK_RESULT);
	HawkIoctlComplete(Irp, Irp->IoStatus.Status, (ULONG)Irp->IoStatus.Information);
}

VOID HawkIoctlCCompositionUnhook(PIRP Irp)
{
	CCOMPOSITION_UNHOOK_RESULT* result;

	result = (CCOMPOSITION_UNHOOK_RESULT*)(Irp->AssociatedIrp.SystemBuffer);
	if (result == NULL)
	{
		HawkIoctlComplete(Irp, STATUS_UNSUCCESSFUL, 0);
		return;
	}

	RtlZeroMemory(result, sizeof(CCOMPOSITION_UNHOOK_RESULT));
	HawkCCommuUnhook(result);

	Irp->IoStatus.Status = STATUS_SUCCESS;
	Irp->IoStatus.Information = sizeof(CCOMPOSITION_UNHOOK_RESULT);
	HawkIoctlComplete(Irp, Irp->IoStatus.Status, (ULONG)Irp->IoStatus.Information);
}
