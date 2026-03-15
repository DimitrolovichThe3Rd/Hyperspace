#pragma once

namespace eat {
    struct eat_entry_t {
        char          m_function_name[ 64 ];
        std::uint64_t m_original_address;
        std::uint64_t m_hook_handler;
        bool          m_active;
    };

    constexpr std::uint32_t max_entries = 512;
    eat_entry_t m_eat_entries[ max_entries ] = {};

    constexpr std::uint8_t eat_shellcode[ ]{
       0x50,
       0x48, 0xB8, 0x00, 0x00, 0x00, 0x00,
       0x00, 0x00, 0x00, 0x00,
       0x48, 0x87, 0x04, 0x24,
       0xC3
    };

    std::int32_t find_entry( const char* function_name ) {
        for ( auto idx = 0; idx < max_entries; idx++ ) {
            if ( m_eat_entries[ idx ].m_active &&
                std::strcmp( m_eat_entries[ idx ].m_function_name, function_name ) == 0 )
                return idx;
        }
        return -1;
    }

    std::int32_t get_next_slot( ) {
        for ( auto idx = 0; idx < max_entries; idx++ ) {
            if ( !m_eat_entries[ idx ].m_active )
                return idx;
        }
        return -1;
    }

    std::int32_t find_entry( void* hook_handler ) {
        for ( auto idx = 0; idx < max_entries; idx++ ) {
            if ( m_eat_entries[ idx ].m_active &&
                m_eat_entries[ idx ].m_hook_handler == reinterpret_cast< std::uint64_t >( hook_handler ) )
                return idx;
        }
        return -1;
    }

    template<typename org_fn>
    bool create_hook(
        std::uint64_t module_base,
        const char* function_name,
        void* hook_handler,
        org_fn* original_fn = nullptr
    ) {
        const auto eat_entry = find_entry( hook_handler );
        if ( eat_entry != -1 ) {
            nt::dbg_print(
                oxorany( "[KEP] create_hook fail: already active handler=0x%llx slot=%d\n" ),
                reinterpret_cast< std::uint64_t >( hook_handler ), eat_entry );
            return false;
        }

        nt::dbg_print(
            oxorany( "[KEP] create_hook start: fn=%s module_base=0x%llx\n" ),
            function_name, module_base );

        const auto dos_header = reinterpret_cast< dos_header_t* >( module_base );
        const auto nt_headers = reinterpret_cast< nt_headers_t* >( module_base + dos_header->m_lfanew );
        if ( !dos_header->is_valid( ) || !nt_headers->is_valid( ) ) {
            nt::dbg_print(
                oxorany( "[KEP] create_hook fail: bad headers fn=%s module_base=0x%llx\n" ),
                function_name, module_base );
            return false;
        }

        const auto exp_dir = nt_headers->m_export_table.as_rva<export_directory_t*>( module_base );
        if ( !exp_dir || !exp_dir->m_number_of_names ) {
            nt::dbg_print(
                oxorany( "[KEP] create_hook fail: no exports fn=%s module_base=0x%llx\n" ),
                function_name, module_base );
            return false;
        }

        auto functions = reinterpret_cast< std::uint32_t* >( module_base + exp_dir->m_address_of_functions );
        auto names = reinterpret_cast< std::uint32_t* >( module_base + exp_dir->m_address_of_names );
        auto ordinals = reinterpret_cast< std::uint16_t* >( module_base + exp_dir->m_address_of_names_ordinals );

        for ( auto idx = 0; idx < exp_dir->m_number_of_names; ++idx ) {
            const auto export_name = reinterpret_cast< const char* >( module_base + names[ idx ] );
            if ( std::strcmp( function_name, export_name ) )
                continue;

            const auto ordinal = ordinals[ idx ];
            const auto function_rva = functions[ ordinal ];
            const auto function_addr = module_base + function_rva;

            const auto target_address = module::copy_on_allocation( nt::m_module_base, sizeof( eat_shellcode ) );
            if ( !target_address ) {
                nt::dbg_print(
                    oxorany( "[KEP] create_hook fail: no cave fn=%s module_base=0x%llx\n" ),
                    function_name, module_base );
                return false;
            }

            if ( !nt::mm_is_address_valid( reinterpret_cast< void* >( target_address ) ) ) {
                nt::dbg_print(
                    oxorany( "[KEP] create_hook fail: invalid cave fn=%s target=0x%llx\n" ),
                    function_name, target_address );
                return false;
            }

            nt::dbg_print(
                oxorany( "[KEP] selected target: target=0x%llx module_base=0x%llx function_addr=0x%llx\n" ),
                target_address, module_base, function_addr );

            if ( original_fn )
                *original_fn = reinterpret_cast< org_fn >( function_addr );

            std::uint8_t shellcode[ sizeof( eat_shellcode ) ];
            std::memcpy( shellcode, eat_shellcode, sizeof( shellcode ) );
            *reinterpret_cast< std::uint64_t* >( shellcode + 3 ) = reinterpret_cast< std::uint64_t >( hook_handler );

            if ( !rw::write_to_read_only(
                reinterpret_cast< void* >( target_address ),
                shellcode,
                sizeof( shellcode )
            ) ) {
                nt::dbg_print(
                    oxorany( "[KEP] create_hook fail: write shellcode fn=%s target=0x%llx\n" ),
                    function_name, target_address );
                return false;
            }

            auto hook_rva = static_cast< std::uint32_t >( target_address - module_base );
            if ( !rw::write_to_read_only(
                reinterpret_cast< void* >( &functions[ ordinal ] ),
                &hook_rva,
                sizeof( std::uint32_t )
            ) ) {
                nt::dbg_print(
                    oxorany( "[KEP] create_hook fail: write EAT fn=%s hook_rva=0x%x\n" ),
                    function_name, hook_rva );
                return false;
            }

            auto next_entry = get_next_slot( );
            strncpy( m_eat_entries[ next_entry ].m_function_name, function_name, sizeof( m_eat_entries[ next_entry ].m_function_name ) - 1 );
            m_eat_entries[ next_entry ].m_function_name[ sizeof( m_eat_entries[ next_entry ].m_function_name ) - 1 ] = '\0';
            m_eat_entries[ next_entry ].m_original_address = function_addr;
            m_eat_entries[ next_entry ].m_hook_handler = reinterpret_cast< std::uint64_t >( hook_handler );
            m_eat_entries[ next_entry ].m_active = true;

            nt::dbg_print(
                oxorany( "[KEP] hook installed: hook_rva=0x%x target=0x%llx orig=0x%llx slot=%d\n" ),
                hook_rva, target_address, function_addr, next_entry );

            _mm_mfence( );
            nt::ke_invalidate_all_caches( );
            return true;
        }

        return false;
    }

    bool remove_hook(
        std::uint64_t module_base,
        const char* function_name
    ) {
        const auto eat_index = find_entry( function_name );
        if ( eat_index == -1 ) {
            nt::dbg_print(
                oxorany( "[KEP] remove_hook fail: not found fn=%s\n" ),
                function_name );
            return false;
        }

        const auto dos_header = reinterpret_cast< dos_header_t* >( module_base );
        const auto nt_headers = reinterpret_cast< nt_headers_t* >( module_base + dos_header->m_lfanew );
        if ( !dos_header->is_valid( ) || !nt_headers->is_valid( ) ) {
            nt::dbg_print(
                oxorany( "[KEP] remove_hook fail: bad headers fn=%s module_base=0x%llx\n" ),
                function_name, module_base );
            return false;
        }

        const auto exp_dir = nt_headers->m_export_table.as_rva<export_directory_t*>( module_base );
        if ( !exp_dir || exp_dir->m_number_of_names == 0 ) {
            nt::dbg_print(
                oxorany( "[KEP] remove_hook fail: no exports fn=%s module_base=0x%llx\n" ),
                function_name, module_base );
            return false;
        }

        auto functions = reinterpret_cast< std::uint32_t* >( module_base + exp_dir->m_address_of_functions );
        auto names = reinterpret_cast< std::uint32_t* >( module_base + exp_dir->m_address_of_names );
        auto ordinals = reinterpret_cast< std::uint16_t* >( module_base + exp_dir->m_address_of_names_ordinals );

        for ( auto idx = 0; idx < exp_dir->m_number_of_names; ++idx ) {
            const auto export_name = reinterpret_cast< const char* >( module_base + names[ idx ] );
            if ( std::strcmp( function_name, export_name ) != 0 )
                continue;

            auto& eat_entry = m_eat_entries[ eat_index ];
            auto original_fn = eat_entry.m_original_address;
            auto original_rva = static_cast< std::uint32_t >( original_fn - module_base );

            const auto ordinal = ordinals[ idx ];
            if ( !rw::write_to_read_only(
                reinterpret_cast< void* >( &functions[ ordinal ] ),
                &original_rva,
                sizeof( std::uint32_t )
            ) ) {
                nt::dbg_print(
                    oxorany( "[KEP] remove_hook fail: restore EAT fn=%s slot=%d\n" ),
                    function_name, eat_index );
                return false;
            }

            nt::dbg_print(
                oxorany( "[KEP] Unhooked: %s slot=%d\n" ),
                function_name, eat_index );

            eat_entry.m_active = false;
            eat_entry.m_original_address = 0;
            eat_entry.m_hook_handler = 0;
            eat_entry.m_function_name[ 0 ] = '\0';
            return true;
        }

        return false;
    }
}