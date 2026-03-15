#pragma once

namespace rw {
    bool copy_memory( void* dest, const void* src, std::uint32_t length ) {
        auto mdl = nt::io_allocate_mdl( dest, length, false, false, 0 );
        if ( !mdl )
            return false;

        nt::mm_build_mdl_for_non_paged_pool( mdl );
        auto map_address = nt::mm_map_locked_pages( mdl, 0 );
        if ( !map_address ) {
            nt::io_free_mdl( mdl );
            return false;
        }

        std::memcpy( map_address, src, length );

        nt::mm_unmap_locked_pages( map_address, mdl );
        nt::io_free_mdl( mdl );
        return true;
    }

    bool write_to_read_only( void* va, void* buffer, std::size_t size ) {
        auto mdl = nt::io_allocate_mdl( va, size, false, false, 0 );
        if ( !mdl )
            return false;

        nt::mm_probe_and_lock_pages( mdl, 0, 0 );

        auto map_address = nt::mm_map_locked_pages_specify_cache( mdl, 0, 0, 0, false, 16 );
        if ( !map_address ) {
            nt::mm_unlock_pages( mdl );
            nt::io_free_mdl( mdl );
            return false;
        }

        if ( nt::mm_protect_mdl_system_address( mdl, 0x40 ) ) {
            nt::mm_unmap_locked_pages( map_address, mdl );
            nt::mm_unlock_pages( mdl );
            nt::io_free_mdl( mdl );
            return false;
        }

        std::memcpy( map_address, buffer, size );

        nt::mm_unmap_locked_pages( map_address, mdl );
        nt::mm_unlock_pages( mdl );
        nt::io_free_mdl( mdl );
        return true;
    }

    bool write_to_remapped_memory( void* va, void* buffer, std::size_t size ) {
        if ( !nt::mm_is_address_valid( va ) ) {
            nt::dbg_print( oxorany( "[rw] Address not valid: 0x%p\n" ), va );
            return false;
        }

        __try {
            auto cr0 = __readcr0( );
            __writecr0( cr0 & ~0x10000 );

            std::memcpy( va, buffer, size );

            __writecr0( cr0 );
            return true;
        }
        __except ( EXCEPTION_EXECUTE_HANDLER ) {
            nt::dbg_print( oxorany( "[rw] Exception writing to 0x%p\n" ), va );
            return false;
        }
    }
}