#pragma once

#include <ntddk.h>
#include "..\common.h"

/*
 * Hidden-communication experiment (port of PIPI HkCommu.cpp):
 *   step 1 (-init):  locate NtCreateCompositionSurfaceHandle in dxgkrnl.sys by
 *                    pattern, create a composition surface in the IOCTL caller's
 *                    process, verify it with ObReferenceObjectByHandle and report
 *                    the kernel object info. The surface handle stays open on
 *                    purpose, later steps reuse it.
 *   step 2 (-hook):  clone the inner object (outer+0x10 target) and its vftable,
 *                    repoint outer+0x10 to the clone, put the hook into clone
 *                    vftable[0] (the slot NtValidateCompositionSurfaceHandle
 *                    calls and checks with cmp eax,1). Data-only modification.
 *   step 2 (-unhook): restore outer+0x10 and free the clones.
 *
 * The hook reads the user stack of the triggering thread through
 * KTHREAD.TrapFrame->Rsp: [+0x28] must hold the channel magic ("HawkDead"),
 * [+0x30] the stack packet. Magic hit -> dispatch (write-back) and return
 * FALSE so the syscall fails cleanly; miss -> call the original slot-0 stub
 * (mov eax,1 / ret) and stay transparent.
 */
BOOLEAN HawkCreateCompositionSurface(CCOMPOSITION_CREATE_RESULT* result);
BOOLEAN HawkCCommuHook(CCOMPOSITION_HOOK_RESULT* result);
BOOLEAN HawkCCommuUnhook(CCOMPOSITION_UNHOOK_RESULT* result);
VOID HawkIoctlCCompositionCreate(PIRP Irp);
VOID HawkIoctlCCompositionHook(PIRP Irp);
VOID HawkIoctlCCompositionUnhook(PIRP Irp);
