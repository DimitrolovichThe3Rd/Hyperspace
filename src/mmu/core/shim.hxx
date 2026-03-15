#pragma once

namespace kse {
	namespace shim {
        guid_t* m_shim_guid = nullptr;
        kse_shim_t* m_kse_shim = nullptr;

        struct shim_driver_entry_t {
            std::uint64_t m_driver_base = 0;
            std::uint32_t m_driver_size = 0;
            wchar_t m_driver_name[ 260 ]{ };
            wchar_t m_full_name[ 260 ]{ };
        };

		namespace hooks {
            static volatile std::uint64_t ob_register_callbacks_count = 0;
            static volatile std::uint64_t ex_allocate_pool_count = 0;
            static volatile std::uint64_t irp_device_control_count = 0;
            static volatile std::uint64_t nt_query_information_token_count = 0;

            using ob_register_callbacks_t = nt_status_t( __stdcall* )( ob_callback_registration_t*, void** );
            ob_register_callbacks_t ob_register_callbacks_orig = nullptr;
            nt_status_t __stdcall ob_register_callbacks( ob_callback_registration_t* callback_registration, void** registration_handle ) {
                _InterlockedIncrement64( reinterpret_cast< volatile std::int64_t* >( &ob_register_callbacks_count ) );
                
                if ( ob_register_callbacks_orig )
                    return ob_register_callbacks_orig( callback_registration, registration_handle );
                
                return nt_status_t::success;
            }

            void __stdcall shimmed_notification( void* driver_object, void* context ) {
                nt::dbg_print( oxorany( "[Shim] Targeted Driver: 0x%llx\n" ), driver_object );
            }

            using ex_allocate_pool_with_tag_t = void*( __stdcall* )( std::uint32_t, std::size_t, std::uint32_t );
            ex_allocate_pool_with_tag_t ex_allocate_pool_with_tag_orig = nullptr;
            void* __stdcall ex_allocate_pool_with_tag( std::uint32_t pool_type, std::size_t number_of_bytes, std::uint32_t tag ) {
                _InterlockedIncrement64( reinterpret_cast< volatile std::int64_t* >( &ex_allocate_pool_count ) );

                if ( ex_allocate_pool_with_tag_orig ) {
                    return ex_allocate_pool_with_tag_orig( pool_type, number_of_bytes, tag );
                }

                return nullptr;
            }


            using nt_query_information_token_t = NTSTATUS( __stdcall* )( HANDLE, std::uint8_t, PVOID, ULONG, PULONG );
            nt_query_information_token_t nt_query_information_token_orig = nullptr;

            NTSTATUS __stdcall nt_query_information_token(
                HANDLE TokenHandle,
                std::uint8_t TokenInformationClass,
                PVOID TokenInformation,
                ULONG TokenInformationLength,
                PULONG ReturnLength ) {
                _InterlockedIncrement64( reinterpret_cast< volatile std::int64_t* >( &nt_query_information_token_count ) );

                if ( nt_query_information_token_orig ) {
                    return nt_query_information_token_orig( TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength );
                }

                return STATUS_SUCCESS;
            }

            using irp_handler_t = nt_status_t( __fastcall* )( void*, void* );
            irp_handler_t irp_device_control_orig = nullptr;
            nt_status_t __fastcall irp_device_control( void* device_object, void* irp ) {
                _InterlockedIncrement64( reinterpret_cast< volatile std::int64_t* >( &irp_device_control_count ) );
                
                if ( irp_device_control_orig )
                    return irp_device_control_orig( device_object, irp );
                
                return nt_status_t::invalid_parameter;
            }
		}

        bool create( ) {
            auto ksep_debug_flag = nt::get_ksep_debug_flag( );
            if ( ksep_debug_flag ) {
                auto old_flag = *ksep_debug_flag;
                *ksep_debug_flag = 0xFFFFFFFF;
                nt::dbg_print( oxorany( "[Shim] Enabled KsepDebugFlag\n" ) );
            }

            auto kse_state_flag = nt::get_kse_state_flag( );
            if ( kse_state_flag && *kse_state_flag != 2 ) {
                nt::dbg_print( oxorany( "[Shim] KSE Flag not enabled\n" ) );
            }

            auto kse_engine = nt::get_kse_engine( );
            if ( kse_engine && !kse_engine->m_state ) {
                nt::dbg_print( oxorany( "[Shim] KSE Engine Flag not ready\n" ) );
            }

            static kse_hook_t exports_hook[ ] = {
                { .m_type = 0, .m_function_name = const_cast< char* >( "ObRegisterCallbacks" ), 
                  .m_hook_function = reinterpret_cast< void* >( hooks::ob_register_callbacks ),
                  .m_original_function = reinterpret_cast< void* >( nt::get_export( oxorany( "ObRegisterCallbacks" ) ) ) },
                { .m_type = 0, .m_function_name = const_cast< char* >( "ExAllocatePoolWithTag" ), 
                  .m_hook_function = reinterpret_cast< void* >( hooks::ex_allocate_pool_with_tag ),
                  .m_original_function = reinterpret_cast< void* >( nt::get_export( oxorany( "ExAllocatePoolWithTag" ) ) ) },
                { .m_type = 0, .m_function_name = const_cast< char* >( "NtQueryInformationToken" ), 
                  .m_hook_function = reinterpret_cast< void* >( hooks::nt_query_information_token ),
                  .m_original_function = reinterpret_cast< void* >( nt::get_export( oxorany( "NtQueryInformationToken" ) ) ) },
                { .m_type = 2 }
            };

            static kse_hook_t callbacks_hook[ ] = {
                { .m_type = 1, .m_callback_id = 114, .m_hook_function = reinterpret_cast< void* >( hooks::irp_device_control ) },
                { .m_type = 2 }
            };

            static kse_hook_collection_t hook_collection[ ] = {
                { .m_type = 0, .m_export_driver_name = nullptr, .m_hook_array = exports_hook },
                { .m_type = 3, .m_export_driver_name = nullptr, .m_hook_array = callbacks_hook },
                { .m_type = 4 }
            };

            static guid_t shim_guid{};
            auto result = nt::ex_uuid_create( &shim_guid );
            if ( result < 0 ) {
                nt::dbg_print( oxorany( "[Shim] Failed to create GUID: 0x%X\n" ), result );
                return false;
            }

            nt::dbg_print( oxorany( "[Shim] Created GUID: %08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X\n" ),
                shim_guid.m_data1, shim_guid.m_data2, shim_guid.m_data3,
                shim_guid.m_data4[ 0 ], shim_guid.m_data4[ 1 ], shim_guid.m_data4[ 2 ], shim_guid.m_data4[ 3 ],
                shim_guid.m_data4[ 4 ], shim_guid.m_data4[ 5 ], shim_guid.m_data4[ 6 ], shim_guid.m_data4[ 7 ] );

            static wchar_t shim_name[ ] = L"HyperspaceShim";
            static kse_shim_t kse_shim = {
                .m_size = 56,
                .m_shim_guid = &shim_guid,
                .m_shim_name = shim_name,
                .m_kse_callback_routines = nullptr,
                .m_shimmed_driver_targeted_notification = nullptr,
                .m_shimmed_driver_untargeted_notification = reinterpret_cast< void* >( hooks::shimmed_notification ),
                .m_hook_collections_array = hook_collection
            };

            m_kse_shim = &kse_shim;
            m_shim_guid = &shim_guid;

            auto kse_register_shim_ex = nt::get_export( oxorany( "KseRegisterShimEx" ) );
            if ( !kse_register_shim_ex )
                return false;

            std::uint8_t stub[ 28 ]{ };
            stub[ 0 ] = 0x48; stub[ 1 ] = 0x83; stub[ 2 ] = 0xEC; stub[ 3 ] = 0x28;
            stub[ 4 ] = 0x4D; stub[ 5 ] = 0x31; stub[ 6 ] = 0xC0;
            stub[ 7 ] = 0x4D; stub[ 8 ] = 0x31; stub[ 9 ] = 0xC9;
            stub[ 10 ] = 0x48; stub[ 11 ] = 0xB8;
            stub[ 20 ] = 0xFF; stub[ 21 ] = 0xD0;
            stub[ 22 ] = 0x48; stub[ 23 ] = 0x83; stub[ 24 ] = 0xC4; stub[ 25 ] = 0x28;
            stub[ 26 ] = 0xC3;
            *reinterpret_cast< std::uint64_t* >( &stub[ 12 ] ) = kse_register_shim_ex;

            auto stub_addr = module::find_unused_space( nt::m_module_base, sizeof( stub ) );
            if ( !stub_addr || !rw::write_to_read_only( reinterpret_cast< void* >( stub_addr ), stub, sizeof( stub ) ) )
                return false;

            using stub_func_t = nt_status_t(*)( kse_shim_t*, void*, std::uint64_t, void* );
            result = reinterpret_cast< stub_func_t >( stub_addr )( m_kse_shim, nullptr, 0, device::m_driver_object );
            if ( result ) {
                nt::dbg_print( oxorany( "[Shim] KseRegisterShimEx failed: 0x%X\n" ), result );
                return false;
            }

            nt::dbg_print( oxorany( "[Shim] Registered successfully\n" ) );
            return true;
        }

        bool apply_to_driver( shim_driver_entry_t shim_driver_entry ) {
            if ( !m_kse_shim )
                return false;

            unicode_string_t driver_path{ };
            nt::rtl_init_unicode_string( &driver_path, shim_driver_entry.m_driver_name );

            unicode_string_t full_path{ };
            nt::rtl_init_unicode_string( &full_path, shim_driver_entry.m_full_name );

            std::uint64_t driver_section = 0;
            nt::mi_obtain_section_for_driver( &full_path, &driver_path, &driver_section );
            if ( !driver_section ) {                
                auto ps_loaded_module_list = reinterpret_cast< list_entry_t* >( nt::get_export( oxorany( "PsLoadedModuleList" ) ) );
                if ( ps_loaded_module_list ) {
                    auto iter_ldr_entry = reinterpret_cast< kldr_data_table_entry_t* >( ps_loaded_module_list->m_flink );
                    while ( reinterpret_cast< list_entry_t* >( iter_ldr_entry ) != ps_loaded_module_list ) {
                        if ( iter_ldr_entry->m_dll_base == reinterpret_cast< void* >( shim_driver_entry.m_driver_base ) ) {
                            if ( iter_ldr_entry->m_section_pointer ) {
                                driver_section = reinterpret_cast< std::uint64_t >( iter_ldr_entry->m_section_pointer );
                                
                                if ( !shim_driver_entry.m_full_name[ 0 ] && iter_ldr_entry->m_full_dll_name.m_buffer && iter_ldr_entry->m_full_dll_name.m_length > 0 ) {
                                    auto copy_len = ( iter_ldr_entry->m_full_dll_name.m_length / sizeof( wchar_t ) );
                                    if ( copy_len < sizeof( shim_driver_entry.m_full_name ) / sizeof( wchar_t ) ) {
                                        std::memcpy( shim_driver_entry.m_full_name, iter_ldr_entry->m_full_dll_name.m_buffer, iter_ldr_entry->m_full_dll_name.m_length );
                                        shim_driver_entry.m_full_name[ copy_len ] = L'\0';
                                        nt::rtl_init_unicode_string( &full_path, shim_driver_entry.m_full_name );
                                    }
                                }
                                
                                nt::dbg_print( oxorany( "[Shim] Found section from module list: 0x%llx\n" ), driver_section );
                                break;
                            }
                        }
                        iter_ldr_entry = reinterpret_cast< kldr_data_table_entry_t* >( iter_ldr_entry->m_in_load_order_links.m_flink );
                    }
                }
                
                if ( !driver_section ) {
                    return false;
                }
            }

            static driver_load_info_t driver_load_info {
                 .m_section_object = reinterpret_cast< void* >( driver_section ),
                 .m_base_address = shim_driver_entry.m_driver_base,
                 .m_size = shim_driver_entry.m_driver_size
            };

            static driver_info_t driver_info {
                .m_name = shim_driver_entry.m_driver_name
            };

            static shim_entry_t entry_storage{ 
                .m_shim_ptr = reinterpret_cast< std::uint64_t >( m_kse_shim ),
                .m_driver_object = reinterpret_cast< std::uint64_t >( device::m_driver_object )
            };

            std::uint8_t shim_list_buffer[ 152 ]{};
            *reinterpret_cast< shim_entry_t** >( shim_list_buffer + 72 ) = &entry_storage;

            // Skip KsepResolveApplicableShimsForDriver - we manually set original functions during initialization

            if ( auto result = nt::kse_apply_shims_to_driver( &driver_load_info, &driver_info, shim_list_buffer, 1 ) ) {
                nt::dbg_print( oxorany( "[Shim] Could not apply shim to driver: 0x%x\n" ), result );
                return false;
            }

            nt::ksep_evnt_log_shims_applied( &driver_info, shim_list_buffer, 1 );

            // Verify import table was actually patched by reading it from memory
            auto exports_collection = &m_kse_shim->m_hook_collections_array[ 0 ];
            if ( exports_collection->m_type == 0 && exports_collection->m_hook_array ) {
                nt::dbg_print( oxorany( "[Shim] Verifying import table patches:\n" ) );
                
                // Parse the driver's PE import directory using custom types
                auto dos_header = reinterpret_cast< dos_header_t* >( shim_driver_entry.m_driver_base );
                if ( dos_header && dos_header->m_magic == pe_magic_t::dos_header ) {
                    auto nt_headers = reinterpret_cast< nt_headers_t* >( 
                        shim_driver_entry.m_driver_base + dos_header->m_lfanew );
                    if ( nt_headers && nt_headers->m_signature == pe_magic_t::nt_headers ) {
                        auto import_dir = &nt_headers->m_import_table;
                        
                        if ( import_dir->m_virtual_address && import_dir->m_size ) {
                            auto import_desc = reinterpret_cast< import_descriptor_t* >( 
                                shim_driver_entry.m_driver_base + import_dir->m_virtual_address );
                            
                            for ( std::uint32_t i = 0; i < 3; i++ ) {
                                if ( exports_collection->m_hook_array[ i ].m_type == 2 ) break;
                                
                                auto func_name = exports_collection->m_hook_array[ i ].m_function_name;
                                if ( !func_name ) continue;
                                
                                // Note: After KsepApplyShimsToDriver, the functions are NOT swapped
                                // m_hook_function still contains the hook, m_original_function contains the original
                                auto hook_func = exports_collection->m_hook_array[ i ].m_hook_function;
                                auto orig_func = exports_collection->m_hook_array[ i ].m_original_function;
                                
                                bool found_any = false;
                                bool found_patched = false;
                                
                                // Search all import descriptors
                                for ( auto desc = import_desc; desc->m_name; desc++ ) {
                                    auto thunk = reinterpret_cast< thunk_data_t* >( 
                                        shim_driver_entry.m_driver_base + desc->m_first_thunk );
                                    auto name_thunk = desc->m_original_first_thunk ? 
                                        reinterpret_cast< thunk_data_t* >( 
                                            shim_driver_entry.m_driver_base + desc->m_original_first_thunk ) : thunk;
                                    
                                    while ( thunk->m_function ) {
                                        // Check if imported by ordinal (high bit set) or by name
                                        if ( !( name_thunk->m_ordinal & 0x8000000000000000ULL ) ) {
                                            auto import_by_name = reinterpret_cast< import_by_name_t* >( 
                                                shim_driver_entry.m_driver_base + name_thunk->m_address_of_data );
                                            
                                            if ( import_by_name && std::strcmp( import_by_name->m_name, func_name ) == 0 ) {
                                                found_any = true;
                                                auto current_value = thunk->m_function;
                                                auto expected_value = reinterpret_cast< std::uint64_t >( hook_func );
                                                auto original_value = reinterpret_cast< std::uint64_t >( orig_func );
                                                
                                                if ( current_value == expected_value ) {
                                                    nt::dbg_print( oxorany( "[Shim] %s: VERIFIED patched to 0x%llx\n" ),
                                                        func_name, current_value );
                                                    found_patched = true;
                                                } else if ( current_value == original_value ) {
                                                    nt::dbg_print( oxorany( "[Shim] %s: PATCH FAILED! Expected 0x%llx, got original 0x%llx\n" ),
                                                        func_name, expected_value, current_value );
                                                } else {
                                                    nt::dbg_print( oxorany( "[Shim] %s: PATCH FAILED! Expected 0x%llx, got unexpected 0x%llx (original=0x%llx)\n" ),
                                                        func_name, expected_value, current_value, original_value );
                                                }
                                                // Don't break - check all entries in case there are multiple
                                            }
                                        }
                                        thunk++;
                                        name_thunk++;
                                    }
                                }
                                
                                if ( !found_any ) {
                                    nt::dbg_print( oxorany( "[Shim] ✗ %s: NOT FOUND in import table - function not imported!\n" ),
                                        func_name );
                                } else if ( !found_patched ) {
                                    nt::dbg_print( oxorany( "[Shim] ✗ %s: Found in import table but NOT PATCHED (KsepPatchImportTableEntry likely failed)\n" ),
                                        func_name );
                                }
                            }
                        } else {
                            nt::dbg_print( oxorany( "[Shim] No import directory found in driver\n" ) );
                        }
                    }
                }
            }

            auto driver_object = nt::get_driver_object_by_name( shim_driver_entry.m_driver_name );
            if ( driver_object ) {
                if ( auto result = nt::kse_shim_driver_io_callbacks( driver_object, &driver_path ) ) {
                    nt::dbg_print( oxorany( "[Shim] Could not apply IO callbacks: 0x%x\n" ), result );
                }
            }

            auto callbacks_collection = &m_kse_shim->m_hook_collections_array[ 1 ];
            if ( callbacks_collection->m_type == 3 && callbacks_collection->m_hook_array ) {
                if ( callbacks_collection->m_hook_array[ 0 ].m_original_function ) {
                    hooks::irp_device_control_orig = reinterpret_cast< hooks::irp_handler_t >(
                        callbacks_collection->m_hook_array[ 0 ].m_original_function );
                    nt::dbg_print( oxorany( "[Shim] IRP_MJ_DEVICE_CONTROL original: 0x%llx\n" ),
                        reinterpret_cast< std::uint64_t >( hooks::irp_device_control_orig ) );
                }
            }

            return true;
        }

        bool apply_to_drivers( ) {
            if ( !m_shim_guid )
                return false;

            auto ps_loaded_module_list = reinterpret_cast< list_entry_t* >( nt::get_export( oxorany( "PsLoadedModuleList" ) ) );
            if ( !ps_loaded_module_list )
                return false;

            auto iter_ldr_entry = reinterpret_cast< kldr_data_table_entry_t* >( ps_loaded_module_list->m_flink );
            int driver_count = 0;
            int applied_count = 0;

            while ( reinterpret_cast< list_entry_t* >( iter_ldr_entry ) != ps_loaded_module_list ) {
                if ( iter_ldr_entry->m_base_dll_name.m_length && iter_ldr_entry->m_base_dll_name.m_length ) {
                    shim_driver_entry_t shim_driver_entry{ };
                    shim_driver_entry.m_driver_base = reinterpret_cast
                        < std::uint64_t >( iter_ldr_entry->m_dll_base );
                    shim_driver_entry.m_driver_size = iter_ldr_entry->m_size_of_image;

                    std::memcpy( shim_driver_entry.m_driver_name, iter_ldr_entry->m_base_dll_name.m_buffer, iter_ldr_entry->m_base_dll_name.m_length );
                    std::memcpy( shim_driver_entry.m_full_name, iter_ldr_entry->m_full_dll_name.m_buffer, iter_ldr_entry->m_full_dll_name.m_length );

                    shim_driver_entry.m_driver_name[ iter_ldr_entry->m_base_dll_name.m_length / 2 ] = L'\0';
                    shim_driver_entry.m_full_name[ iter_ldr_entry->m_full_dll_name.m_length / 2 ] = L'\0';

                    driver_count++;
                    if ( apply_to_driver( shim_driver_entry ) )
                        applied_count++;
                }

                iter_ldr_entry = reinterpret_cast< kldr_data_table_entry_t* >( iter_ldr_entry->m_in_load_order_links.m_flink );
            }

            nt::dbg_print( oxorany( "[Shim] apply: Applied shim to %d/%d drivers\n" ), applied_count, driver_count );
            return applied_count > 0;
        }
	}
}
