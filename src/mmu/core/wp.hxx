#pragma once

namespace wp {
    KIRQL disable( ) {
        KIRQL irql = KeRaiseIrqlToDpcLevel( );
        auto cr0 = __readcr0( );
        cr0 &= 0xfffffffffffeffff;
        __writecr0( cr0 );
        _disable( );
        return irql;
    }

    void enable( KIRQL irql ) {
        ULONG_PTR cr0 = __readcr0( );
        cr0 |= 0x10000;
        _enable( );
        __writecr0( cr0 );
        KeLowerIrql( irql );
    }
}