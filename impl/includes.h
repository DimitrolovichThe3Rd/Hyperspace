#pragma once
#define current_cr3 __readcr3( )
#define return_address _ReturnAddress( )
//#define MY_PROJECT_ROOT

#include <cstdarg>
#include <impl/std/std.h>
#include <impl/std/stdlib.h>
#include <impl/std/type_traits/type_traits.h>
#include <impl/std/unique_ptr/unique_ptr.h>

#include <dep/hde/hde.h>
#include <dep/hexrays/hexrays.h>
#include <dep/oxorany/include.h>

//#include <impl/obfus/obfus.hxx>
//#include <impl/obfus/bogus.hxx>

#include <src/ntoskrnl/ia32/ia32.h>
#include <src/ntoskrnl/ntoskrnl.hxx>
#include <src/ntoskrnl/exports/exports.hxx>
#include <src/handler/device/device.hxx>

#include <src/mmu/mmu.hxx>
#include <src/mmu/core/wp.hxx>
#include <src/mmu/core/rw.hxx>
#include <src/mmu/core/tlb.hxx>

#include <src/paging/pagetables.h>
#include <src/mmu/core/phys.hxx>

#include <src/paging/hide/hide.hxx>
#include <src/paging/dpm/dpm.hxx>
#include <src/paging/paging.hxx>

#include <src/paging/ptm/ptm.hxx>
#include <src/paging/pth/pth.hxx>

#include <src/mmu/process/process.hxx>
#include <src/paging/hyperspace/hyperspace.hxx>

#include <src/mmu/core/hal/trap/handler.hxx>
#include <src/mmu/core/hal/trap/trap.hxx>
#include <src/mmu/core/hal/stack.hxx>

#include <src/mmu/core/nmi/handler.hxx>
#include <src/mmu/core/nmi/nmi.hxx>

#include <src/mmu/core/ssdt/ssdt.hxx>
#include <src/mmu/core/ssdt/entry.hxx>

#include <src/mmu/core/etw/hook.hxx>
#include <src/mmu/core/etw/etw.hxx>

#include <src/mmu/module/module.hxx>
#include <src/mmu/core/shim.hxx>
#include <src/mmu/core/vad.hxx>
#include <src/mmu/core/eat.hxx>

#include <src/handler/client/control.h>
#include <src/handler/client/root/root.hxx>
#include <src/handler/client/client.hxx>

#include <src/mmu/core/eac/structs.h>
#include <src/mmu/core/eac/memory.hxx>
#include <src/mmu/core/eac/hooks.hxx>
#include <src/mmu/core/eac/eac.hxx>

#include <src/mmu/core/callback.hxx>
#include <src/handler/handler.hxx>