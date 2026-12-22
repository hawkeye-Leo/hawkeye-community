#include "ccpage.h"
#include "memory.h"
#include "utils.h"
#include "HawkMain.h"
#include <ntifs.h>
#include <intrin.h>

/*
 * PTE bits used here. Only the Owner bit is ever written; every other bit
 * (present, write, NX, accessed, ...) is left exactly as the memory manager
 * created it.
 */
#define CCOMMU2_PTE_PRESENT        0x1ULL
#define CCOMMU2_PTE_OWNER          0x4ULL   /* U/S: 1 = accessible from CPL3 */
#define CCOMMU2_PTE_PA_MASK        0x0000FFFFFFFFF000ULL

/*
 * Single-page state. The page and the shared-level addresses are resolved
 * once at creation; every later -init call reuses them and only adds a
 * per-process PML4E flip.
 */
static PVOID g_Commu2Page = NULL;
static ULONG64 g_Commu2Va = 0;
static ULONG64 g_Commu2PteAddress = 0;
static ULONG64 g_Commu2PdeAddress = 0;
static ULONG64 g_Commu2PdptAddress = 0;
static ULONG64 g_Commu2Pml4Address = 0;   /* self-map VA; its CONTENT is per-process */

/*
 * Self-mapped address of the leaf PTE covering va. The canonical high bits
 * (the 0xFFFF prefix of kernel VAs) must be stripped with PA_MASK first:
 * shifting an unmasked VA keeps the prefix and the offset lands far beyond
 * the self-map -> bugcheck on read. Same two-line computation as the reference
 * lookup in memory.c (HawkIoctlGetVirtualAddressPte).
 */
static ULONG64 Commu2PteAddress(ULONG64 va)
{
	return g_PteBase + ((((va & PA_MASK)) >> 12) << 3);
}

/*
 * Walk one level up the recursive self-map: applying the PTE formula to the
 * self-mapped VA of a child entry yields the self-mapped VA of its parent
 * entry (PTE -> PDE -> PDPTE -> PML4E), same as memory.c line 341.
 */
static ULONG64 Commu2ParentEntryAddress(ULONG64 childEntrySelfMapVa)
{
	return g_PteBase + ((((childEntrySelfMapVa & PA_MASK)) >> 12) << 3);
}

/*
 * Flip the Owner bit on the CURRENT process's PML4E copy. Runs in the IOCTL
 * caller's context, so the self-map resolves through this process's PML4.
 */
static VOID Commu2FlipPml4Current(PULONG64 outBefore, PULONG64 outAfter)
{
	ULONG64 before = *(volatile ULONG64*)g_Commu2Pml4Address;
	*(volatile ULONG64*)g_Commu2Pml4Address = before | CCOMMU2_PTE_OWNER;
	*outBefore = before;
	*outAfter = *(volatile ULONG64*)g_Commu2Pml4Address;
}

/*
 * Flip the Owner bit on the TARGET process's PML4E copy: attach so the
 * self-map resolves through the target's PML4, then write. No invlpg needed
 * for the target -- it has never accessed this VA, so no stale TLB entry can
 * exist in its context.
 */
static UCHAR Commu2FlipPml4ForPid(ULONG pid, PULONG64 outAddress, PULONG64 outBefore, PULONG64 outAfter)
{
	PEPROCESS process = NULL;
	NTSTATUS status;
	KAPC_STATE apcState;
	UCHAR errCode = CCOMMU2_ERR_NONE;
	ULONG64 address = g_Commu2Pml4Address;
	ULONG64 before;

	status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
	if (!NT_SUCCESS(status))
	{
		return CCOMMU2_ERR_PID;
	}

	KeStackAttachProcess((PRKPROCESS)process, &apcState);
	if (!MmIsAddressValidEx((PVOID)address))
	{
		errCode = CCOMMU2_ERR_PARENT_STATE;
	}
	else
	{
		before = *(volatile ULONG64*)address;
		*(volatile ULONG64*)address = before | CCOMMU2_PTE_OWNER;
		*outAddress = address;
		*outBefore = before;
		*outAfter = *(volatile ULONG64*)address;
		/*
		 * Flush stale walk state for this VA in the TARGET's context: if the
		 * target already tried to read the page before the flip, its CPU may
		 * have cached the U/S=0 PML4E in the paging-structure caches. INVLPG
		 * clears both the TLB entry and those caches for this linear address
		 * on the current CPU.
		 */
		__invlpg((PVOID)g_Commu2Va);
	}
	KeUnstackDetachProcess(&apcState);
	ObDereferenceObject(process);
	return errCode;
}

BOOLEAN HawkCommu2Init(CCOMMU2_INIT_RESULT* result)
{
	PHYSICAL_ADDRESS maxPa;
	ULONG64 pml4Before = 0;
	ULONG64 pml4After = 0;
	ULONG targetPidInput;

	if (result == NULL)
	{
		return FALSE;
	}

	/* targetPid rides in on the METHOD_BUFFERED buffer -- save it before clearing. */
	targetPidInput = result->targetPid;

	result->va = 0;
	result->pa = 0;
	result->pteAddress = 0;
	result->pteBefore = 0;
	result->pteAfter = 0;
	result->pdeAddress = 0;
	result->pdeBefore = 0;
	result->pdeAfter = 0;
	result->pdptAddress = 0;
	result->pdptBefore = 0;
	result->pdptAfter = 0;
	result->pml4Address = 0;
	result->pml4Before = 0;
	result->pml4After = 0;
	result->pageReused = 0;
	result->errCode = CCOMMU2_ERR_NONE;
	result->status = STATUS_SUCCESS;
	result->targetPid = targetPidInput;

	if (g_PteBase == 0)
	{
		result->errCode = CCOMMU2_ERR_PTE_BASE;
		result->status = STATUS_HAWK_NO_PTE_BASE;
		DBG_PRINT("ccpage: g_PteBase is not resolved");
		return FALSE;
	}

	if (g_Commu2Page == NULL)
	{
		/* First call: allocate the one page, stamp the magic, walk the tables. */
		maxPa.QuadPart = MAXULONG64;
		g_Commu2Page = MmAllocateContiguousMemory(PAGE_SIZE, maxPa);
		if (g_Commu2Page == NULL)
		{
			result->errCode = CCOMMU2_ERR_ALLOC;
			result->status = STATUS_INSUFFICIENT_RESOURCES;
			DBG_PRINT("ccpage: MmAllocateContiguousMemory failed");
			return FALSE;
		}

		RtlZeroMemory(g_Commu2Page, PAGE_SIZE);
		*(volatile ULONG64*)g_Commu2Page = CCOMMU2_MAGIC;
		g_Commu2Va = (ULONG64)g_Commu2Page;

		g_Commu2PteAddress = Commu2PteAddress((ULONG64)g_Commu2Page);
		g_Commu2PdeAddress = Commu2ParentEntryAddress(g_Commu2PteAddress);
		g_Commu2PdptAddress = Commu2ParentEntryAddress(g_Commu2PdeAddress);
		g_Commu2Pml4Address = Commu2ParentEntryAddress(g_Commu2PdptAddress);
		result->pteAddress = g_Commu2PteAddress;
		result->pdeAddress = g_Commu2PdeAddress;
		result->pdptAddress = g_Commu2PdptAddress;

		if (!MmIsAddressValidEx((PVOID)g_Commu2PteAddress))
		{
			result->errCode = CCOMMU2_ERR_PTE_STATE;
			result->status = STATUS_UNSUCCESSFUL;
			DBG_PRINT("ccpage: leaf PTE self-map address unreadable, va=%p pte=%p",
				g_Commu2Page, (PVOID)g_Commu2PteAddress);
			g_Commu2Page = NULL;   /* retry fresh next time; the failed page stays leaked */
			return FALSE;
		}

		result->pteBefore = *(volatile ULONG64*)g_Commu2PteAddress;
		if ((result->pteBefore & CCOMMU2_PTE_PRESENT) == 0)
		{
			result->errCode = CCOMMU2_ERR_PTE_STATE;
			result->status = STATUS_UNSUCCESSFUL;
			DBG_PRINT("ccpage: leaf PTE not present, va=%p pte=%I64x", g_Commu2Page, result->pteBefore);
			g_Commu2Page = NULL;   /* retry fresh next time; the failed page stays leaked */
			return FALSE;
		}

		if (!MmIsAddressValidEx((PVOID)g_Commu2PdeAddress) ||
			!MmIsAddressValidEx((PVOID)g_Commu2PdptAddress) ||
			!MmIsAddressValidEx((PVOID)g_Commu2Pml4Address))
		{
			result->errCode = CCOMMU2_ERR_PARENT_STATE;
			result->status = STATUS_UNSUCCESSFUL;
			DBG_PRINT("ccpage: parent entry unreadable, pde=%p pdpt=%p pml4=%p",
				(PVOID)g_Commu2PdeAddress, (PVOID)g_Commu2PdptAddress, (PVOID)g_Commu2Pml4Address);
			g_Commu2Page = NULL;   /* retry fresh next time; the failed page stays leaked */
			return FALSE;
		}

		/*
		 * Shared levels: PTE/PDE/PDPTE live in the kernel tables referenced by
		 * every process, one write makes them global. U/S is ANDed across all
		 * four levels, so sibling pages stay protected -- their own leaf PTE
		 * remains U/S=0.
		 */
		result->pdeBefore = *(volatile ULONG64*)g_Commu2PdeAddress;
		result->pdptBefore = *(volatile ULONG64*)g_Commu2PdptAddress;

		*(volatile ULONG64*)g_Commu2PteAddress = result->pteBefore | CCOMMU2_PTE_OWNER;
		*(volatile ULONG64*)g_Commu2PdeAddress = result->pdeBefore | CCOMMU2_PTE_OWNER;
		*(volatile ULONG64*)g_Commu2PdptAddress = result->pdptBefore | CCOMMU2_PTE_OWNER;
		result->pteAfter = *(volatile ULONG64*)g_Commu2PteAddress;
		result->pdeAfter = *(volatile ULONG64*)g_Commu2PdeAddress;
		result->pdptAfter = *(volatile ULONG64*)g_Commu2PdptAddress;

		/* Caller's own PML4E copy, then report it as this call's flip. */
		Commu2FlipPml4Current(&pml4Before, &pml4After);
		result->pml4Address = g_Commu2Pml4Address;
		result->pml4Before = pml4Before;
		result->pml4After = pml4After;
		result->pageReused = 0;
	}
	else
	{
		/*
		 * Page already exists: reuse it. Without -pid the caller's own PML4E
		 * is re-flipped idempotently (self-heal for this process); with a
		 * different -pid the target's copy is flipped below. Either way the
		 * reported PML4E values are real, never zeros.
		 */
		result->va = g_Commu2Va;
		result->pa = MmGetPhysicalAddress(g_Commu2Page).QuadPart & CCOMMU2_PTE_PA_MASK;
		result->pageReused = 1;
		Commu2FlipPml4Current(&pml4Before, &pml4After);
		result->pml4Address = g_Commu2Pml4Address;
		result->pml4Before = pml4Before;
		result->pml4After = pml4After;
	}

	result->va = g_Commu2Va;
	result->pa = MmGetPhysicalAddress(g_Commu2Page).QuadPart & CCOMMU2_PTE_PA_MASK;
	__invlpg(g_Commu2Page);

	/*
	 * Per-process part: -pid:<pid> (different from the caller) gets its own
	 * PML4E flipped through an attach. Its reported values overwrite the
	 * caller-side ones, so the UI shows exactly the flip this request asked
	 * for. The kernel DBGPRINT always logs both.
	 */
	if (result->targetPid != 0)
	{
		ULONG currentPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
		if (result->targetPid != currentPid)
		{
			UCHAR errCode = Commu2FlipPml4ForPid(result->targetPid,
				&result->pml4Address, &result->pml4Before, &result->pml4After);
			if (errCode != CCOMMU2_ERR_NONE)
			{
				result->errCode = errCode;
				result->status = STATUS_UNSUCCESSFUL;
				DBG_PRINT("ccpage: per-pid PML4E flip failed, pid=%u errCode=%u", result->targetPid, errCode);
				return FALSE;
			}
		}
	}

	result->errCode = CCOMMU2_ERR_NONE;
	result->status = STATUS_SUCCESS;

	DBG_PRINT("ccpage: page=%p pa=%I64x reused=%u targetPid=%u pml4=%p %I64x -> %I64x",
		g_Commu2Page, result->pa, result->pageReused, result->targetPid,
		(PVOID)result->pml4Address, result->pml4Before, result->pml4After);
	return TRUE;
}

VOID HawkIoctlCommu2Init(PIRP Irp)
{
	CCOMMU2_INIT_RESULT* result;

	result = (CCOMMU2_INIT_RESULT*)(Irp->AssociatedIrp.SystemBuffer);
	if (result == NULL)
	{
		HawkIoctlComplete(Irp, STATUS_UNSUCCESSFUL, 0);
		return;
	}

	/* targetPid is an input on the METHOD_BUFFERED shared buffer (0 = caller). */
	HawkCommu2Init(result);

	Irp->IoStatus.Status = STATUS_SUCCESS;
	Irp->IoStatus.Information = sizeof(CCOMMU2_INIT_RESULT);
	HawkIoctlComplete(Irp, Irp->IoStatus.Status, (ULONG)Irp->IoStatus.Information);
}
