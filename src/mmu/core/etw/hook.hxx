#pragma once

namespace eac {
    namespace hooks {
        bool register_hooks( );
    }
}

namespace etw {
    struct syscall_entry_t {
        std::uint32_t m_idx;
        void* m_hook;
        void** m_orig;
    };

    constexpr std::size_t max_hooks = 64;
    syscall_entry_t m_hooks[ max_hooks ]{ };
    std::size_t m_count = 0;

    namespace handler {
        bool is_process( eprocess_t* process, const char* target_process ) {
           if ( !nt::mm_is_address_valid( process ) )
                return false;

            auto image_file_name = process::get_image_file_name( process );
            return std::strstr_lowercase( image_file_name, target_process );
        }

        nt_status_t( *nt_allocate_uuids_org )( ularge_integer_t*, unsigned long*, unsigned long*, char* ) = nullptr;
        nt_status_t nt_allocate_uuids_hk( ularge_integer_t* time, unsigned long* range, unsigned long* sequence, char* seed ) {
            if ( is_process( nt::ps_get_current_process( ), oxorany( "FortniteClient" ) ) ||
                is_process( nt::ps_get_current_process( ), oxorany( "FortniteLauncher" ) ) ||
                is_process( nt::ps_get_current_process( ), oxorany( "Rust" ) ) ) {
                nt::dbg_print( oxorany( "[ETW] Blocked Mac Address\n" ) );
                return nt_status_t::unsuccessful;
            }
            
            return nt_allocate_uuids_org( time, range, sequence, seed );
        }

        nt_status_t( __stdcall* nt_query_system_information_org )( system_information_class_t, void*, unsigned long, unsigned long* ) = nullptr;
        nt_status_t __stdcall nt_query_system_information_hk( system_information_class_t system_information_class, void* system_information, unsigned long system_information_length, unsigned long* return_length ) {
            if ( is_process( nt::ps_get_current_process( ), oxorany( "FortniteClient" ) ) ||
                is_process( nt::ps_get_current_process( ), oxorany( "FortniteLauncher" ) ) ||
                is_process( nt::ps_get_current_process( ), oxorany( "Rust" ) ) ) {
                switch ( system_information_class ) {
                case system_firmware_table_information: {
                    nt::dbg_print( oxorany( "[ETW] Blocked secure boot check\n" ) );
                    return nt_status_t::unsuccessful;
                } break;
                case system_workload_allowed_information: {
                    nt::dbg_print( oxorany( "[ETW] Blocked debugger check\n" ) );
                    return nt_status_t::unsuccessful;
                } break;
                case system_dynamic_time_zone_information: {
                    nt::dbg_print( oxorany( "[ETW] Blocked code integrity check\n" ) );
                    return nt_status_t::unsuccessful;
                } break;
                case 103: {
                    nt::dbg_print( oxorany( "[ETW] Blocked Driver verifier check\n" ) );
                    return nt_status_t::unsuccessful;
                } break;
                case 50: {
                    nt::dbg_print( oxorany( "[ETW] Blocked Kernel address space info\n" ) );

                    if ( return_length ) {
                        *return_length = sizeof( ULONG );
                    }

                    if ( system_information && system_information_length >= sizeof( ULONG ) ) {
                        *( PULONG )system_information = 0;
                    }

                    return nt_status_t::success;
                } break;
                //case 182: {
                //    nt::dbg_print( oxorany( "[ETW] Blocked Hvci check\n" ) );

                //    const auto expected_size = 4 * sizeof( bool );

                //    if ( return_length ) {
                //        *return_length = expected_size;
                //    }

                //    if ( !system_information ) {
                //        return nt_status_t::info_length_mismatch;
                //    }

                //    if ( system_information_length < expected_size ) {
                //        return nt_status_t::buffer_too_small;
                //    }

                //    auto info = static_cast< bool* >( system_information );
                //    info[ 0 ] = true;  // SecureKernelRunning
                //    info[ 1 ] = true;  // HvciEnabled
                //    info[ 2 ] = false;  // HvciStrictMode 
                //    info[ 3 ] = false;  // DebugEnabled

                //    return nt_status_t::success;
                //} break;
                //case 5: {
                //    nt::dbg_print( oxorany( "[ETW] Blocked Processes check\n" ) );
                //    return nt_status_t::unsuccessful;
                //} break;
                //case 11: {
                //    nt::dbg_print( oxorany( "[ETW] Blocked Module check\n" ) );
                //    return nt_status_t::unsuccessful;
                //} break;
                }
            }

            return nt_query_system_information_org(
                system_information_class,
                system_information,
                system_information_length,
                return_length
            );
        }

        nt_status_t( __stdcall* nt_device_io_control_file_org )( void*, void*, void*, void*, io_status_block_t*, unsigned long, void*, unsigned long, void*, unsigned long ) = nullptr;
        nt_status_t __stdcall nt_device_io_control_file_hk(
            void* file_handle,
            void* event,
            void* apc_routine,
            void* apc_context,
            io_status_block_t* io_status_block,
            unsigned long io_control_code,
            void* input_buffer,
            unsigned long input_buffer_length,
            void* output_buffer,
            unsigned long output_buffer_length
        ) {
            if ( is_process( nt::ps_get_current_process( ), oxorany( "FortniteClient" ) ) ||
                is_process( nt::ps_get_current_process( ), oxorany( "FortniteLauncher" ) ) ||
                is_process( nt::ps_get_current_process( ), oxorany( "Rust" ) ) ) {
                file_object_t* file_object = nullptr;
                auto result = nt::ob_reference_object_by_handle(
                    file_handle,
                    0,
                    nt::io_file_object_type( ),
                    0,
                    reinterpret_cast< void** >( &file_object ),
                    nullptr
                );

                if ( !result && file_object ) {
                    __try {
                        auto device_object = file_object->m_device_object;
                        if ( device_object && nt::mm_is_address_valid( device_object ) ) {
                            unsigned long return_length = 0;
                            object_name_information_t* name_info = nullptr;
                            nt::ob_query_name_string( device_object, name_info, 0, &return_length );

                            if ( return_length ) {
                                name_info = reinterpret_cast< object_name_information_t* >( mmu::alloc_page( return_length ) );
                                result = nt::ob_query_name_string( device_object, name_info, return_length, &return_length );

                                if ( !result ) {
                                    unicode_string_t target_device;
                                    nt::rtl_init_unicode_string( &target_device, oxorany( L"\\Device\\EasyAntiCheat_EOS" ) );
                                    if ( !nt::rtl_compare_unicode_string( &name_info->name, &target_device, true ) ) {

                                    }
                                }
                                
                                //mmu::free_page( reinterpret_cast< std::uint64_t >( name_info ), return_length );
                            }
                        }
                    } __except ( 1 ) { }

                    nt::ob_dereference_object( file_object );
                }
            }

            return nt_device_io_control_file_org(
                file_handle,
                event,
                apc_routine,
                apc_context,
                io_status_block,
                io_control_code,
                input_buffer,
                input_buffer_length,
                output_buffer,
                output_buffer_length
            );
        }

        NTSTATUS( __stdcall* nt_open_file_org )(
            PHANDLE FileHandle,
            ACCESS_MASK DesiredAccess,
            object_attributes_t* ObjectAttributes,
            PIO_STATUS_BLOCK IoStatusBlock,
            ULONG ShareAccess,
            ULONG OpenOptions
        ) = nullptr;
        NTSTATUS __stdcall nt_open_file_hk(
            PHANDLE FileHandle,
            ACCESS_MASK DesiredAccess,
            object_attributes_t* ObjectAttributes,
            PIO_STATUS_BLOCK IoStatusBlock,
            ULONG ShareAccess,
            ULONG OpenOptions
        ) {
            //if ( is_called_from_target( ) ) {

            //    nt::dbg_print( oxorany( "[ETW] NtOpenFile called: access=0x%x, share=0x%x, options=0x%x\n" ),
            //        DesiredAccess, ShareAccess, OpenOptions );
            //}

            return nt_open_file_org(
                FileHandle,
                DesiredAccess,
                ObjectAttributes,
                IoStatusBlock,
                ShareAccess,
                OpenOptions
            );
        }

        NTSTATUS( __stdcall* nt_read_file_org )(
            HANDLE FileHandle,
            HANDLE Event,
            void* ApcRoutine,
            void* ApcContext,
            PIO_STATUS_BLOCK IoStatusBlock,
            PVOID Buffer,
            ULONG Length,
            PLARGE_INTEGER ByteOffset,
            PULONG Key
        ) = nullptr;
        NTSTATUS __stdcall nt_read_file_hk(
            HANDLE FileHandle,
            HANDLE Event,
            void* ApcRoutine,
            void* ApcContext,
            PIO_STATUS_BLOCK IoStatusBlock,
            PVOID Buffer,
            ULONG Length,
            PLARGE_INTEGER ByteOffset,
            PULONG Key
        ) {
            //if ( is_called_from_target( ) ) {

            //    std::uint64_t offset = 0;
            //    if ( ByteOffset ) {
            //        offset = ByteOffset->QuadPart;
            //    }
            //    nt::dbg_print( oxorany( "[ETW] NtReadFile called: handle=0x%llx, length=0x%x, offset=0x%llx\n" ),
            //        FileHandle, Length, offset );

            //   // return 1;
            //}

            return nt_read_file_org(
                FileHandle,
                Event,
                ApcRoutine,
                ApcContext,
                IoStatusBlock,
                Buffer,
                Length,
                ByteOffset,
                Key
            );
        }

        NTSTATUS( __stdcall* nt_write_file_org )(
            HANDLE FileHandle,
            HANDLE Event,
            void* ApcRoutine,
            void* ApcContext,
            PIO_STATUS_BLOCK IoStatusBlock,
            PVOID Buffer,
            ULONG Length,
            PLARGE_INTEGER ByteOffset,
            PULONG Key
        ) = nullptr;
        NTSTATUS __stdcall nt_write_file_hk(
            HANDLE FileHandle,
            HANDLE Event,
            void* ApcRoutine,
            void* ApcContext,
            PIO_STATUS_BLOCK IoStatusBlock,
            PVOID Buffer,
            ULONG Length,
            PLARGE_INTEGER ByteOffset,
            PULONG Key
        ) {
            //if ( is_called_from_target( ) ) {
            //    std::uint64_t offset = 0;
            //    if ( ByteOffset ) {
            //        offset = ByteOffset->QuadPart;
            //    }
            //    nt::dbg_print( oxorany( "[ETW] NtWriteFile called: handle=0x%llx, length=0x%x, offset=0x%llx\n" ),
            //        FileHandle, Length, offset );
            //}

            return nt_write_file_org(
                FileHandle,
                Event,
                ApcRoutine,
                ApcContext,
                IoStatusBlock,
                Buffer,
                Length,
                ByteOffset,
                Key
            );
        }

        nt_status_t( __fastcall* nt_terminate_process_org )( void*, unsigned int ) = nullptr;
        nt_status_t __fastcall nt_terminate_process_hk( void* process_handle, unsigned int exit_code ) {
            eprocess_t* terminating_process = nullptr;
            auto result = nt::ob_reference_object_by_handle(
                process_handle,
                1,
                nt::ps_process_type( ),
                0,
                reinterpret_cast< void** >( &terminating_process ),
                nullptr
            );

            if ( !result ) {
                if ( is_process( nt::ps_get_current_process( ), oxorany( "FortniteClient" ) ) ||
                    is_process( nt::ps_get_current_process( ), oxorany( "FortniteLauncher" ) ) ||
                    is_process( nt::ps_get_current_process( ), oxorany( "Rust" ) ) ) {
                    eac::hooks::register_hooks( );
                }
            }

            return nt_terminate_process_org(
                process_handle,
                exit_code
            );
        }
    }

    namespace hook {
        std::size_t find( std::uint32_t idx ) {
            for ( std::size_t i = 0; i < m_count; i++ ) {
                if ( m_hooks[ i ].m_idx == idx )
                    return i;
            }
            return static_cast< std::size_t >( -1 );
        }

        void capture( std::uint32_t syscall_idx, void** handler ) {
            if ( !handler )
                return;

            auto idx = find( syscall_idx );
            if ( idx == static_cast< std::size_t >( -1 ) )
                return;

            auto& entry = m_hooks[ idx ];
            if ( !entry.m_orig || !entry.m_hook )
                return;

            *entry.m_orig = *handler;
            *handler = entry.m_hook;
        }

        template < typename org_t >
        bool register_hook( const char* name, void* hook, org_t* orig ) {
            if ( !hook || !orig )
                return false;

            if ( m_count >= max_hooks ) {
                nt::dbg_print( oxorany( "[ETW] Max hooks reached (%zu)\n" ), max_hooks );
                return false;
            }

            auto syscall_idx = ssdt::get_syscall_index( name );
            if ( syscall_idx == static_cast< std::uint32_t >( -1 ) ) {
                nt::dbg_print( oxorany( "[ETW] Could not get syscall index: %s\n" ), name );
                return false;
            }

            if ( find( syscall_idx ) != static_cast< std::size_t >( -1 ) ) {
                nt::dbg_print( oxorany( "[ETW] Hook already registered: %s (0x%x)\n" ), name, syscall_idx );
                return false;
            }

            auto& entry = m_hooks[ m_count++ ];
            entry.m_idx = syscall_idx;
            entry.m_hook = hook;
            entry.m_orig = reinterpret_cast< void** >( orig );

            nt::dbg_print( oxorany( "[ETW] Registered hook: %s (0x%x)\n" ), name, syscall_idx );
            return true;
        }
    }

    bool register_hooks( ) {
        if ( !hook::register_hook(
            oxorany( "NtAllocateUuids" ),
            reinterpret_cast< void* >( handler::nt_allocate_uuids_hk ),
            &handler::nt_allocate_uuids_org
        ) ) return false;

        if ( !hook::register_hook(
            oxorany( "NtQuerySystemInformation" ),
            reinterpret_cast< void* >( handler::nt_query_system_information_hk ),
            &handler::nt_query_system_information_org
        ) ) return false;

        if ( !hook::register_hook(
            oxorany( "NtDeviceIoControlFile" ),
            reinterpret_cast< void* >( handler::nt_device_io_control_file_hk ),
            reinterpret_cast< void** >( &handler::nt_device_io_control_file_org )
        ) ) return false;

        if ( !hook::register_hook(
            oxorany( "NtTerminateProcess" ),
            reinterpret_cast< void* >( handler::nt_terminate_process_hk ),
            reinterpret_cast< void** >( &handler::nt_terminate_process_org )
        ) ) return false;

        //hook::register_hook(
        //    oxorany( "NtOpenFile" ),
        //    reinterpret_cast< void* >( handler::nt_open_file_hk ),
        //    reinterpret_cast< void** >( &handler::nt_open_file_org )
        //);

        //hook::register_hook(
        //    oxorany( "NtReadFile" ),
        //    reinterpret_cast< void* >( handler::nt_read_file_hk ),
        //    reinterpret_cast< void** >( &handler::nt_read_file_org )
        //);

        //hook::register_hook(
        //    oxorany( "NtWriteFile" ),
        //    reinterpret_cast< void* >( handler::nt_write_file_hk ),
        //    reinterpret_cast< void** >( &handler::nt_write_file_org )
        //);

        return true;
    }
}