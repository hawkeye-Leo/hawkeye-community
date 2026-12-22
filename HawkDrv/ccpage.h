#pragma once

#include <ntddk.h>
#include "..\common.h"

/*
 * !commu2 experiment: allocate ONE 4KB contiguous page in kernel space, stamp
 * CCOMMU2_MAGIC into it, then enable the Owner (U/S, bit 2) on the WHOLE
 * page-table walk -- leaf PTE plus PDE / PDPTE / PML4E.
 *
 * Levels below the PML4 (PTE/PDE/PDPTE) live in the shared kernel tables: one
 * flip makes them global. The PML4 itself is a per-process copy, so its entry
 * is flipped per process: without -pid the caller's own copy is flipped, with
 * -pid:<pid> the driver attaches to the target and flips its copy. The page
 * is created exactly once; repeated -init calls reuse it and only add new
 * per-process PML4E flips. Nothing is restored on purpose.
 */
BOOLEAN HawkCommu2Init(CCOMMU2_INIT_RESULT* result);
VOID HawkIoctlCommu2Init(PIRP Irp);
