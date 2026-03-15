#pragma once

namespace nt {
    kpcr_t* ke_get_pcr( ) {
        return reinterpret_cast< kpcr_t* >( KeGetPcr( ) );
    }

    nt_status_t ps_resume_thread( ethread_t* thread, unsigned long* suspend_count ) {
        static std::uint64_t ps_resume_thread = 0ull;
        if ( !ps_resume_thread ) {
            std::uint64_t section_base;
            std::uint64_t section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &section_base, &section_size ) )
                return nt_status_t::not_supported;

            ps_resume_thread = nt::find_ida_pattern(
                section_base, section_size,
                oxorany( "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC ? 48 8B DA 48 8B F9 E8 ? ? ? ? 65 48 8B 14 25" )
            );
            if ( !ps_resume_thread )
                return nt_status_t::not_supported;
        }

        using ps_resume_thread_t = nt_status_t( __fastcall* )( ethread_t*, unsigned long* );
        return reinterpret_cast< ps_resume_thread_t >( ps_resume_thread )( thread, suspend_count );
    }

    void kd_acquire_debugger_lock( std::uint8_t* old_irql ) {
        static std::uint64_t kd_acquire_debugger_lock = 0ull;
        if ( !kd_acquire_debugger_lock ) {
            kd_acquire_debugger_lock = nt::get_export( oxorany( "KdAcquireDebuggerLock" ) );
            if ( !kd_acquire_debugger_lock )
                return;
        }

        using kd_acquire_debugger_lock_t = bool( __fastcall* )( std::uint8_t* );
        reinterpret_cast< kd_acquire_debugger_lock_t >( kd_acquire_debugger_lock )( old_irql );
    }

    bool kd_release_debugger_lock( std::uint8_t irql ) {
        static std::uint64_t kd_release_debugger_lock = 0ull;
        if ( !kd_release_debugger_lock ) {
            kd_release_debugger_lock = nt::get_export( oxorany( "KdReleaseDebuggerLock" ) );
            if ( !kd_release_debugger_lock )
                return false;
        }

        using kd_release_debugger_lock_t = bool( __fastcall* )( std::uint8_t );
        return reinterpret_cast< kd_release_debugger_lock_t >( kd_release_debugger_lock )( irql );
    }

    std::uint64_t* get_kdp_debug_routine_select( ) {
        static std::uint64_t* kdp_debug_routine_select = 0;
        if ( !kdp_debug_routine_select ) {
            auto halp_initialize_timers = reinterpret_cast< std::uint8_t* > (
                nt::scan_ida_pattern(
                    oxorany( "48 89 5C 24 ? 48 89 74 24 ? 48 89 7C 24 ? 41 54 48 83 EC" )
                ) );
            if ( !halp_initialize_timers )
                return 0;

            while ( !( halp_initialize_timers[ 0 ] == 0x48 &&
                halp_initialize_timers[ 1 ] == 0x8B &&
                halp_initialize_timers[ 2 ] == 0x1D ) )
                halp_initialize_timers++;

            auto kdp_debug_routine_select_rva = *reinterpret_cast< std::int32_t* >( halp_initialize_timers + 3 );
            kdp_debug_routine_select = reinterpret_cast< std::uint64_t* >( halp_initialize_timers + 7 + kdp_debug_routine_select_rva );
        }

        return kdp_debug_routine_select;
    }

    std::uint64_t get_halp_stall_counter( ) {
        static std::uint64_t halp_stall_counter = 0;
        if ( !halp_stall_counter ) {
            auto halp_initialize_timers = reinterpret_cast< std::uint8_t* > (
                nt::scan_ida_pattern(
                    oxorany( "48 89 5C 24 ? 57 48 81 EC ? ? ? ? 48 8B D9" )
                ) );
            if ( !halp_initialize_timers )
                return 0;

            while ( !( halp_initialize_timers[ 0 ] == 0x48 &&
                halp_initialize_timers[ 1 ] == 0x8B &&
                halp_initialize_timers[ 2 ] == 0x1D ) )
                halp_initialize_timers++;

            auto halp_stall_counter_rva = *reinterpret_cast< std::int32_t* >( halp_initialize_timers + 3 );
            halp_stall_counter = *reinterpret_cast< std::uint64_t* >( halp_initialize_timers + 7 + halp_stall_counter_rva );
        }

        return halp_stall_counter;
    }

    bool ke_alert_thread( kthread_t* target_thread ) {
        static std::uint64_t ke_alert_thread = 0ull;
        if ( !ke_alert_thread ) {
            ke_alert_thread = nt::get_export( oxorany( "KeAlertThread" ) );
            if ( !ke_alert_thread )
                return false;
        }

        using ke_alert_thread_t = bool( __fastcall* )( kthread_t*, int );
        return reinterpret_cast< ke_alert_thread_t >( ke_alert_thread )( target_thread, 0 );
    }

    nt_status_t mm_mark_physical_memory_as_bad( std::uint64_t physical_address, std::size_t size ) {
        static std::uint64_t mm_mark_physical_memory_as_bad = 0ull;
        if ( !mm_mark_physical_memory_as_bad ) {
            mm_mark_physical_memory_as_bad = nt::get_export( oxorany( "MmMarkPhysicalMemoryAsBad" ) );
            if ( !mm_mark_physical_memory_as_bad )
                return nt_status_t::unsuccessful;
        }

        physical_address_t phys_addr{ physical_address };
        ularge_integer_t phys_size{ .m_quad_part = size };

        using mi_copy_on_write_t = nt_status_t( __fastcall* )( physical_address_t*, ularge_integer_t* );
        return reinterpret_cast< mi_copy_on_write_t >( mm_mark_physical_memory_as_bad )( &phys_addr, &phys_size );
    }

    nt_status_t mi_copy_on_write( std::uint64_t virtual_address, std::uint64_t* pte_address ) {
        static std::uint64_t mi_copy_on_write = 0ull;
        if ( !mi_copy_on_write ) {
            mi_copy_on_write = nt::scan_ida_pattern(
                oxorany( "48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 ? ? ? ? 48 81 EC ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 85 ? ? ? ? 48 8B 1A" )
            );
            if ( !mi_copy_on_write )
                return nt_status_t::unsuccessful;
        }

        using mi_copy_on_write_t = nt_status_t( __fastcall* )( std::uint64_t, std::uint64_t*, std::int64_t, std::int32_t );
        return reinterpret_cast< mi_copy_on_write_t >( mi_copy_on_write )( virtual_address, pte_address, -1, 0 );
    }

    std::uint32_t ps_get_process_session_id( eprocess_t* process ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "PsGetProcessSessionId" ) );
            if ( !fn_address )
                return false;
        }

        using function_t = std::uint32_t( __stdcall* )( eprocess_t* );
        return reinterpret_cast< function_t >( fn_address )( process );
    }

	bool ke_initialize_apc( kapc_t* apc, kthread_t* thread, std::uint8_t environment,
		pkkernel_routine_t kernel_routine, pkrundown_routine_t rundown_routine,
		pknormal_routine_t normal_routine, kprocessor_mode_t apc_mode, void* normal_context ) {
		static std::uint64_t fn_address = 0ull;
		if ( !fn_address ) {
			fn_address = nt::get_export( oxorany( "KeInitializeApc" ) );
			if ( !fn_address )
				return false;
		}

		using function_t = bool( __stdcall* )( kapc_t*, kthread_t*, std::uint8_t,
			pkkernel_routine_t, pkrundown_routine_t, pknormal_routine_t,
			kprocessor_mode_t, void* );
		return reinterpret_cast< function_t >( fn_address )( apc, thread, environment,
			kernel_routine, rundown_routine, normal_routine, apc_mode, normal_context );
	}

    nt_status_t rtl_create_user_thread( void* process_handle,
        void* security_descriptor,
        bool create_suspended, unsigned long stack_zero_bits,
        unsigned long* stack_reserved, unsigned long* stack_commit,
        void* start_address, void* start_parameter,
        void** thread_handle, client_id_t* client_id ) {
        static std::uint64_t rtl_create_user_thread = 0ull;
        if ( !rtl_create_user_thread ) {
            rtl_create_user_thread = nt::get_export( oxorany( "RtlCreateUserThread" ) );
            if ( !rtl_create_user_thread )
                return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( __stdcall* )( void*, void*, bool, unsigned long, unsigned long*, unsigned long*, void*, void*, void**, client_id_t* );
        return reinterpret_cast< function_t >( rtl_create_user_thread )( process_handle, security_descriptor,
            create_suspended, stack_zero_bits,
            stack_reserved, stack_commit,
            start_address, start_parameter,
            thread_handle, client_id );
    }

	bool ke_insert_queue_apc( kapc_t* apc, void* system_arg1 = nullptr, void* system_arg2 = nullptr,
		std::int32_t priority_increment = 0 ) {
		static std::uint64_t fn_address = 0ull;
		if ( !fn_address ) {
			fn_address = nt::get_export( oxorany( "KeInsertQueueApc" ) );
			if ( !fn_address )
				return false;
		}

		using function_t = bool( __stdcall* )( kapc_t*, void*, void*, std::int32_t );
		return reinterpret_cast< function_t >( fn_address )( apc, system_arg1, system_arg2, priority_increment );
	}

	bool ke_test_alert_thread( kprocessor_mode_t mode = kprocessor_mode_t::user_mode ) {
		static std::uint64_t fn_address = 0ull;
		if ( !fn_address ) {
			fn_address = nt::get_export( oxorany( "KeTestAlertThread" ) );
			if ( !fn_address )
				return false;
		}

		using function_t = bool( __stdcall* )( kprocessor_mode_t );
		return reinterpret_cast< function_t >( fn_address )( mode );
	}

    std::uint8_t* get_etwp_max_pmc_counter( ) {
        std::uint8_t* etwp_max_pmc_counter = nullptr;
        if ( !etwp_max_pmc_counter ) {
            std::uint64_t section_base;
            std::uint64_t section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &section_base, &section_size ) )
                return nullptr;

            auto etwp_max_pmc_counter_ref = nt::find_ida_pattern(
                section_base, section_size,
                oxorany( "44 3B 05 ? ? ? ? 0F 87" )
            );
            if ( !etwp_max_pmc_counter_ref )
                return nullptr;

            auto etwp_max_pmc_counter_offset = *reinterpret_cast< std::int32_t* >( etwp_max_pmc_counter_ref + 3 );
            etwp_max_pmc_counter = reinterpret_cast< std::uint8_t* >( etwp_max_pmc_counter_ref + 7 + etwp_max_pmc_counter_offset );
        }

        return etwp_max_pmc_counter;
    }


    std::uint64_t get_etwp_debugger_data( ) {
        static std::uint64_t etwp_debugger_data = 0;
        if ( !etwp_debugger_data ) {
            std::uint64_t section_base;
            std::uint64_t section_size;
            if ( !get_section( oxorany( ".data" ), &section_base, &section_size ) )
                return false;

            auto etwp_debugger_data_ref = find_ida_pattern(
                section_base, section_size,
                oxorany( "2C 08 04 38 0C" )
            );
            if ( !etwp_debugger_data_ref ) {
                if ( !get_section( oxorany( ".rdata" ), &section_base, &section_size ) )
                    return false;

                etwp_debugger_data_ref = find_ida_pattern(
                    section_base, section_size,
                    oxorany( "2C 08 04 38 0C" )
                );
            }

            if ( !etwp_debugger_data_ref )
                return false;

            etwp_debugger_data = etwp_debugger_data_ref - 2;
        }

        return etwp_debugger_data;
    }

    std::uint64_t* get_halp_performance_counter( ) {
        auto ke_query_performance_counter = nt::get_export( oxorany( "KeQueryPerformanceCounter" ) );
        if ( !ke_query_performance_counter )
            return nullptr;

        auto scan_ptr = reinterpret_cast< std::uint8_t* >( ke_query_performance_counter + 0x05 );
        while ( !( scan_ptr[ 0 ] == 0x48 && scan_ptr[ 1 ] == 0x8B ) ) {
            scan_ptr++;
        }

        scan_ptr += 0x08;

        auto rel_offset = *reinterpret_cast< std::int32_t* >( scan_ptr + 3 );
        auto halp_performance_counter = reinterpret_cast< std::uint64_t* >( scan_ptr + 7 + rel_offset );

        return halp_performance_counter;
    }

    nt_status_t mi_obtain_section_for_driver( unicode_string_t* string1, unicode_string_t* driver_path, std::uint64_t* driver_section ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
                return static_cast< nt_status_t >( -1 );

            fn_address =
                nt::find_ida_pattern( page_section_base, page_section_size,
                    oxorany( "48 8B C4 48 89 58 ? 48 89 68 ? 48 89 70 ? 57 41 54 41 55 41 56 41 57 48 83 EC ? 48 8B 74 24" ) );
            if ( !fn_address )
                return static_cast< nt_status_t >( -1 );
        }

        using function_t = nt_status_t( __stdcall* )( unicode_string_t*, unicode_string_t*, std::uint64_t, std::uint64_t, std::uint64_t* );
        return reinterpret_cast< function_t >( fn_address )( string1, driver_path, 0, 0, driver_section );
    }

    bool mm_set_page_protection( std::uint64_t virtual_address, std::size_t size, std::uint64_t protection ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::scan_ida_pattern( oxorany( "48 89 5C 24 ? 55 56 57 41 56 41 57 48 81 EC ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 84 24 ? ? ? ? 41 8B D8 4C 8B FA" ) );
            if ( !fn_address )
                return static_cast< nt_status_t >( -1 );
        }

        using function_t = bool( __stdcall* )( std::uint64_t, std::size_t, std::uint64_t );
        return reinterpret_cast< function_t >( fn_address )( virtual_address, size, protection );
    }

    nt_status_t ex_uuid_create( guid_t* uuid ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ExUuidCreate" ) );
            if ( !fn_address ) return static_cast< nt_status_t >( -1 );
        }

        using function_t = nt_status_t( __stdcall* )( guid_t* );
        return reinterpret_cast< function_t >( fn_address )( uuid );
    }

    nt_status_t kse_register_shim_ex( kse_shim_t* kse_shim, driver_object_t* driver_object ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
                return static_cast< nt_status_t >( -1 );

            fn_address =
                nt::find_ida_pattern( page_section_base, page_section_size,
                    oxorany( "4C 8B DC 49 89 5B ? 49 89 6B ? 56 57 41 55 41 56 41 57 48 83 EC ? 49 8B E9" ) );
            if ( !fn_address )
                return static_cast< nt_status_t >( -1 );
        }

        using function_t = nt_status_t( __stdcall* )( kse_shim_t*, driver_object_t*, std::uint64_t, void* );
        return reinterpret_cast< function_t >( fn_address )( kse_shim, driver_object, 0, nullptr );
    }

    kse_engine_t* get_kse_engine( ) {
        static kse_engine_t* kse_engine = nullptr;
        if ( !kse_engine ) {
            auto kse_unregister_shim = reinterpret_cast< std::uint8_t* >(
                get_export( oxorany( "KseUnregisterShim" ) ) 
                );
            if ( !kse_unregister_shim ) return nullptr;

            while ( !( kse_unregister_shim[ 0 ] == 0x48 &&
                kse_unregister_shim[ 1 ] == 0x8D &&
                kse_unregister_shim[ 2 ] == 0x0D ) )
                kse_unregister_shim++;

            auto rel = *reinterpret_cast< std::int32_t* >( kse_unregister_shim + 3 );
            auto ke_engine = kse_unregister_shim + 7 + rel;
            kse_engine = reinterpret_cast< kse_engine_t* >( ke_engine );
        }

        return kse_engine;
    }

    std::uint32_t* get_ksep_debug_flag( ) {
        static std::uint32_t* flag_addr = nullptr;
        if ( !flag_addr ) {
            std::uint64_t page_base, page_size;
            if ( !get_section( oxorany( "PAGE" ), &page_base, &page_size ) )
                return nullptr;

            auto pattern = find_ida_pattern( page_base, page_size, oxorany( "8B 05 ? ? ? ? 84 C2 74" ) );
            if ( !pattern )
                return nullptr;

            auto rel_offset = *reinterpret_cast< std::int32_t* >( pattern + 2 );
            flag_addr = reinterpret_cast< std::uint32_t* >( pattern + 6 + rel_offset );
        }

        return flag_addr;
    }

    std::uint32_t* get_kse_state_flag( ) {
        static std::uint32_t* flag_addr = nullptr;
        if ( !flag_addr ) {
            std::uint64_t page_base, page_size;
            if ( !get_section( oxorany( "PAGE" ), &page_base, &page_size ) )
                return nullptr;

            auto pattern = find_ida_pattern( page_base, page_size, oxorany( "8B 05 ? ? ? ? 48 8B DA 4C 8B F9" ) );
            if ( !pattern )
                return nullptr;

            auto rel_offset = *reinterpret_cast< std::int32_t* >( pattern + 2 );
            flag_addr = reinterpret_cast< std::uint32_t* >( pattern + 6 + rel_offset );
        }

        return flag_addr;
    }

    nt_status_t kse_apply_shims_to_driver( driver_load_info_t* driver_load_info, driver_info_t* driver_info, void* shim_list_buffer, std::uint32_t shim_count ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            std::uint64_t page_section_base, page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
                return static_cast< nt_status_t >( -1 );

            fn_address = nt::find_ida_pattern( page_section_base, page_section_size,
                oxorany( "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 41 54 41 55 41 56 41 57 48 83 EC ? 45 8B F9" ) );
            if ( !fn_address )
                return static_cast< nt_status_t >( -1 );
        }

        using function_t = nt_status_t( __fastcall* )( void*, void*, void*, std::uint32_t );
        return reinterpret_cast< function_t >( fn_address )( driver_load_info, driver_info, shim_list_buffer, shim_count );
    }

    void rtl_init_unicode_string( unicode_string_t* destination_string, const wchar_t* source_string ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "RtlInitUnicodeString" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( * )( unicode_string_t* destination_string, const wchar_t* source_string );

        reinterpret_cast< function_t >( fn_address )( destination_string, source_string );
    }

    object_type_t* io_driver_object_type( ) {
        static auto io_driver_object_type_ptr = 0ull;
        if ( !io_driver_object_type_ptr ) {
            io_driver_object_type_ptr = nt::get_export( oxorany( "IoDriverObjectType" ) );
            if ( !io_driver_object_type_ptr ) return nullptr;
        }

        return *reinterpret_cast< object_type_t** >( io_driver_object_type_ptr );
    }

    nt_status_t ob_reference_object_by_name( unicode_string_t* object_name, std::uint32_t attributes, void* access_state, std::uint32_t desired_access, object_type_t* object_type, std::uint8_t access_mode, void* parse_context, void** object ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ObReferenceObjectByName" ) );
            if ( !fn_address )
                return static_cast< nt_status_t >( -1 );
        }

        using function_t = nt_status_t( __fastcall* )( unicode_string_t*, std::uint32_t, void*, std::uint32_t, object_type_t*, std::uint8_t, void*, void** );
        return reinterpret_cast< function_t >( fn_address )( object_name, attributes, access_state, desired_access, object_type, access_mode, parse_context, object );
    }

    driver_object_t* get_driver_object_by_name( const wchar_t* driver_name ) {
        wchar_t driver_path[ 260 ]{};
        std::size_t name_len = wcslen( driver_name );
        if ( name_len >= 4 && _wcsicmp( driver_name + name_len - 4, oxorany( L".sys" ) ) == 0 ) {
            name_len -= 4;
        }

        wcscpy( driver_path, oxorany( L"\\Driver\\" ) );
        wcsncat( driver_path, driver_name, name_len );
        driver_path[ 8 + name_len ] = L'\0';

        unicode_string_t object_name{};
        rtl_init_unicode_string( &object_name, driver_path );

        void* driver_object = nullptr;
        auto status = ob_reference_object_by_name( &object_name, 0x40, nullptr, 0, nt::io_driver_object_type( ), 0, nullptr, &driver_object );
        if ( status >= 0 && driver_object ) {
            return reinterpret_cast< driver_object_t* >( driver_object );
        }

        return nullptr;
    }


    void ksep_evnt_log_shims_applied( driver_info_t* driver_name, void* shim_list, std::uint32_t shim_count ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::scan_ida_pattern( 
                oxorany( "48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 ? 48 81 EC ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 45 ? 45 33 E4 48 89 4D" ) );
            if ( !fn_address )
                return;
        }

        using function_t = void( __fastcall* )( driver_info_t*, void*, std::uint32_t );
        reinterpret_cast< function_t >( fn_address )( driver_name, shim_list, shim_count );
    }

    nt_status_t kse_shim_driver_io_callbacks( driver_object_t* driver_object, unicode_string_t* driver_path ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            std::uint64_t page_section_base, page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
                return static_cast< nt_status_t >( -1 );

            fn_address = nt::find_ida_pattern( page_section_base, page_section_size,
                oxorany( "48 8B C4 48 89 58 ? 48 89 70 ? 48 89 78 ? 55 41 56 41 57 48 8D 68 ? 48 81 EC ? ? ? ? 4C 8B 71" ) );
            if ( !fn_address )
                return static_cast< nt_status_t >( -1 );
        }

        using function_t = nt_status_t( __fastcall* )( std::uint64_t*, std::uint64_t, unicode_string_t* );
        return reinterpret_cast< function_t >( fn_address )( reinterpret_cast< std::uint64_t* >( driver_object ), 0, driver_path );
    }

    char mi_is_page_on_bad_list( mmpfn_t* pfn_entry ) {
        static void* mi_is_page_on_bad_list = nullptr;
        if ( !mi_is_page_on_bad_list ) {
            mi_is_page_on_bad_list = reinterpret_cast< void* >(
                nt::scan_ida_pattern(
                    oxorany( "8A 41 ? 24 ? 3C ? 74" ) )
                );
            if ( !mi_is_page_on_bad_list )
                return 0;
        }

        using function_t = char( __stdcall* )( mmpfn_t* );
        return reinterpret_cast< function_t >( mi_is_page_on_bad_list )( pfn_entry );
    }

    char mi_make_page_bad( mmpfn_t* pfn_entry, char lock ) {
        static void* mi_make_page_bad = nullptr;
        if ( !mi_make_page_bad ) {
            mi_make_page_bad = reinterpret_cast< void* >(
                nt::scan_ida_pattern(
                    oxorany( "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 48 83 EC ? 8B F2 8B EA" ) )
                );
            if ( !mi_make_page_bad )
                return 0;
        }

        using function_t = char( __stdcall* )( mmpfn_t*, char );
        return reinterpret_cast< function_t >( mi_make_page_bad )( pfn_entry, lock );
    }

    nt_status_t mm_mark_physical_memory_as_bad( physical_address_t* start_address, ularge_integer_t* number_of_bytes ) {
        static void* mm_mark_physical_memory_as_bad = nullptr;
        if ( !mm_mark_physical_memory_as_bad ) {
            mm_mark_physical_memory_as_bad = reinterpret_cast< void* >(
                nt::scan_ida_pattern(
                    oxorany( "48 89 5C 24 ? 48 89 74 24 ? 48 89 7C 24 ? 55 48 8B EC 48 81 EC ? ? ? ? 83 65 ? ? 41 8B F8" ) )
                );
            if ( !mm_mark_physical_memory_as_bad )
                return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( __stdcall* )( physical_address_t*, ularge_integer_t* );
        return reinterpret_cast< function_t >( mm_mark_physical_memory_as_bad )( start_address, number_of_bytes );
    }

    std::uint32_t get_os_version( ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "RtlGetVersion" ) );
            if ( !fn_address ) return 0;
        }

        os_version_info_t os_version = { 0 };
        using function_t = nt_status_t( __stdcall* )( os_version_info_t* );
        auto result = reinterpret_cast< function_t >( fn_address )( &os_version );
        if ( !result && os_version.m_build_number ) {
            return os_version.m_build_number;
        }

        return 0;
    }

    void* get_mi_system_partition( ) {
        static void* mi_system_partition = nullptr;
        if ( !mi_system_partition ) {
            auto mi_lock_page_table_page_addr = nt::scan_ida_pattern(
                oxorany( "40 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC ? 45 33 FF" )
            );
            if ( !mi_lock_page_table_page_addr ) {
                mi_lock_page_table_page_addr = nt::scan_ida_pattern(
                    oxorany( "40 53 56 57 41 54 41 56 41 57 48 83 EC" )
                );
                if ( !mi_lock_page_table_page_addr )
                    return nullptr;
            }

            auto mi_lock_page_table_page = reinterpret_cast< std::uint8_t* >(
                mi_lock_page_table_page_addr
                );

            while ( !( mi_lock_page_table_page[ 0 ] == 0x48 &&
                mi_lock_page_table_page[ 1 ] == 0x8D &&
                mi_lock_page_table_page[ 2 ] == 0x2D ) )
                mi_lock_page_table_page++;

            auto offset = *reinterpret_cast< std::int32_t* >( mi_lock_page_table_page + 3 );
            mi_system_partition = reinterpret_cast< void* >(
                reinterpret_cast< std::uint64_t >( mi_lock_page_table_page ) + 7 + offset
                );
        }

        return mi_system_partition;
    }

    std::uint64_t mi_allocate_driver_page( void* mi_system_partition ) {
        static void* mi_allocate_driver_page = nullptr;
        if ( !mi_allocate_driver_page ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
                return 0;

            mi_allocate_driver_page = reinterpret_cast< void* >(
                nt::find_ida_pattern( page_section_base, page_section_size,
                    oxorany( "48 89 5C 24 ? 48 89 74 24 ? 48 89 7C 24 ? 55 48 8B EC 48 81 EC ? ? ? ? 83 65 ? ? 41 8B F8" ) )
                );
            if ( !mi_allocate_driver_page )
                return 0;
        }

        using funcion_t = std::uint64_t( * )( void*, std::uint64_t, char );
        return reinterpret_cast< funcion_t >( mi_allocate_driver_page )( mi_system_partition, 0, 0 );
    }

    bool mm_initialize_process_address_space( eprocess_t* clone_process, eprocess_t* target_process ) {
        static void* mm_init_proc_addr_space = nullptr;
        if ( !mm_init_proc_addr_space ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
                return false;

            mm_init_proc_addr_space = reinterpret_cast< void* >(
                nt::find_ida_pattern( page_section_base, page_section_size,
                    oxorany( "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 ? ? ? ? 48 81 EC ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 85 ? ? ? ? 0F 57 C0 4D 8B E0" ) )
                );
            if ( !mm_init_proc_addr_space )
                return false;
        }

        ULONG flags = 0;
        using function_t = __int64( eprocess_t*, eprocess_t*, void*, ULONG*, int );
        auto result = reinterpret_cast< function_t* >( mm_init_proc_addr_space )(
            clone_process, target_process, nullptr, &flags, 0 );

        return result == 0;
    }

    unsigned short rtl_capture_stack_back_trace(
        unsigned long FramesToSkip,
        unsigned long FramesToCapture,
        void** BackTrace,
        unsigned long* BackTraceHash ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "RtlCaptureStackBackTrace" ) );
            if ( !fn_address ) return 0;
        }

        using function_t = unsigned short( * )( unsigned long, unsigned long, void**, unsigned long* );
        return reinterpret_cast< function_t >( fn_address )(
            FramesToSkip,
            FramesToCapture,
            BackTrace,
            BackTraceHash
            );
    }

    ULONG __stdcall rtl_walk_frame_chain( PVOID* Callers, ULONG Count, ULONG Flags ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "RtlWalkFrameChain" ) );
            if ( !fn_address ) return 0;
        }

        using function_t = ULONG( __stdcall* )( PVOID*, ULONG, ULONG );
        return reinterpret_cast< function_t >( fn_address )( Callers, Count, Flags );
    }

    void ex_initialize_rundown_protection( void* rundown_ref ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ExInitializeRundownProtection" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( * )( void* );
        reinterpret_cast< function_t >( fn_address )( rundown_ref );
    }

    bool ex_acquire_rundown_protection( void* rundown_ref ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ExAcquireRundownProtection" ) );
            if ( !fn_address ) return false;
        }

        using function_t = bool( * )( void* );
        return reinterpret_cast< function_t >( fn_address )( rundown_ref );
    }

    void ex_release_rundown_protection( void* rundown_ref ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ExReleaseRundownProtection" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( * )( void* );
        reinterpret_cast< function_t >( fn_address )( rundown_ref );
    }

    void rtl_restore_context( context_t* context, exception_record_t* exception_record ) {
        static auto rtl_restore_context = 0ull;
        if ( !rtl_restore_context ) {
            rtl_restore_context = nt::get_export( oxorany( "RtlRestoreContext" ) );
            if ( !rtl_restore_context ) return;
        }

        using function_t = void( context_t*, exception_record_t* );
        reinterpret_cast< function_t* >( rtl_restore_context )( context, exception_record );
    }

    nt_status_t ob_query_name_string(
        void* object,
        object_name_information_t* object_name_info,
        unsigned long length,
        unsigned long* return_length
    ) {
        static auto ob_query_name_string = 0ull;
        if ( !ob_query_name_string ) {
            ob_query_name_string = nt::get_export( oxorany( "ObQueryNameString" ) );
            if ( !ob_query_name_string ) return {};
        }

        using function_t = nt_status_t( void*, object_name_information_t*, unsigned long, unsigned long* );
        return reinterpret_cast< function_t* >( ob_query_name_string )( object, object_name_info, length, return_length );
    }

    object_type_t* ob_get_object_type( void* object ) {
        static auto ob_get_object_type = 0ull;
        if ( !ob_get_object_type ) {
            ob_get_object_type = nt::get_export( oxorany( "ObGetObjectType" ) );
            if ( !ob_get_object_type ) return {};
        }

        using function_t = object_type_t * ( void* );
        return reinterpret_cast< function_t* >( ob_get_object_type )( object );
    }

    bool ps_is_system_thread( ethread_t* thread ) {
        static auto ps_is_system_thread = 0ull;
        if ( !ps_is_system_thread ) {
            ps_is_system_thread = nt::get_export( oxorany( "PsIsSystemThread" ) );
            if ( !ps_is_system_thread ) return {};
        }

        using function_t = bool( ethread_t* );
        return reinterpret_cast< function_t* >( ps_is_system_thread )( thread );
    }

    std::uint8_t* get_rtlp_debug_print_callbacks_active( ) {
        static std::uint8_t* rtlp_debug_print_callbacks_active = nullptr;
        if ( !rtlp_debug_print_callbacks_active ) {
            auto vbdg_print_ex = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "vDbgPrintEx" ) )
                );
            if ( !vbdg_print_ex ) return nullptr;

            auto scan_ptr = vbdg_print_ex;
            while ( scan_ptr[ 0 ] != 0xe8 )
                scan_ptr++;

            auto relative_offset = *reinterpret_cast< std::int32_t* >( scan_ptr + 1 );
            auto dbg_print_ex_with_prefix_internal = scan_ptr + 5 + relative_offset;

            while ( !( dbg_print_ex_with_prefix_internal[ 0 ] == 0x80 &&
                dbg_print_ex_with_prefix_internal[ 1 ] == 0x3d ) )
                dbg_print_ex_with_prefix_internal++;

            relative_offset = *reinterpret_cast< std::int32_t* >( dbg_print_ex_with_prefix_internal + 3 );
            rtlp_debug_print_callbacks_active = dbg_print_ex_with_prefix_internal + 7 + relative_offset;
        }

        return rtlp_debug_print_callbacks_active;
    }

    list_entry_t* get_rtlp_debug_print_callback_list( ) {
        list_entry_t* rtlp_debug_print_callback_list = nullptr;
        if ( !rtlp_debug_print_callback_list ) {
            auto dbgp_remove_debug_print_callback = nt::scan_ida_pattern( oxorany( "4C 8D 3D ? ? ? ? 4C 8D 73" ) );
            if ( !dbgp_remove_debug_print_callback ) {
                dbgp_remove_debug_print_callback = nt::scan_ida_pattern( oxorany( "48 8D 15 ? ? ? ? EB ? 4C 8D 77" ) );
                if ( !dbgp_remove_debug_print_callback ) return { };
            }

            auto rel = *reinterpret_cast< std::int32_t* >( dbgp_remove_debug_print_callback + 3 );
            rtlp_debug_print_callback_list = reinterpret_cast< list_entry_t* >( dbgp_remove_debug_print_callback + 7 + rel );
            if ( !rtlp_debug_print_callback_list ) return { };
        }

        return rtlp_debug_print_callback_list;
    }

    std::uint8_t* get_kd_ignore_um_exceptions( ) {
        static std::uint8_t* kd_ignore_um_exceptions_ptr = nullptr;
        if ( !kd_ignore_um_exceptions_ptr ) {
            std::uint64_t pagekd_section_base;
            std::uint64_t pagekd_section_size;
            if ( !nt::get_section( oxorany( "PAGEKD" ), &pagekd_section_base, &pagekd_section_size ) ) {
                return nullptr;
            }

            auto kd_init_system = reinterpret_cast< std::uint8_t* >(
                nt::find_ida_pattern(
                    pagekd_section_base, pagekd_section_size,
                    oxorany( "48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 81 EC ? ? ? ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 84 24 ? ? ? ? 45 33 ED" )
                )
                );
            if ( !kd_init_system ) return {};

            while ( !( kd_init_system[ 0 ] == 0x88 ||
                kd_init_system[ 1 ] == 0x1D ||
                kd_init_system[ 2 ] == 0xD9 ) )
                kd_init_system++;

            auto rel = *reinterpret_cast< std::int32_t* >( kd_init_system + 3 );
            kd_ignore_um_exceptions_ptr = kd_init_system + 7 + rel;
        }

        return kd_ignore_um_exceptions_ptr;
    }

    std::uint32_t* get_po_all_proc_intr_disabled( ) {
        static std::uint32_t* po_all_proc_intr_disabled_ptr = nullptr;
        if ( !po_all_proc_intr_disabled_ptr ) {
            std::uint64_t pagekd_section_base;
            std::uint64_t pagekd_section_size;
            if ( !nt::get_section( oxorany( "PAGEKD" ), &pagekd_section_base, &pagekd_section_size ) ) {
                return { };
            }

            auto kd_enter_debugger = reinterpret_cast< std::uint8_t* >(
                nt::find_ida_pattern(
                    pagekd_section_base, pagekd_section_size,
                    oxorany( "48 8B C4 48 89 58 ? 48 89 68 ? 48 89 70 ? 48 89 78 ? 41 56 48 83 EC ? 48 8B F2 48 8B F9" )
                )
                );
            if ( !kd_enter_debugger ) return {};

            while ( !( kd_enter_debugger[ 0 ] == 0x38 ||
                kd_enter_debugger[ 1 ] == 0x1D ||
                kd_enter_debugger[ 2 ] == 0x2A ) )
                kd_enter_debugger++;

            auto rel = *reinterpret_cast< std::int32_t* >( kd_enter_debugger + 2 );
            po_all_proc_intr_disabled_ptr = reinterpret_cast< std::uint32_t* >( kd_enter_debugger + 6 + rel );
            if ( !po_all_proc_intr_disabled_ptr )
                return { };
        }

        return po_all_proc_intr_disabled_ptr;
    }

    std::uint32_t* get_nt_global_flags( ) {
        static std::uint32_t* nt_global_flags_ptr = 0ull;
        if ( !nt_global_flags_ptr ) {
            auto rtl_get_nt_global_flags = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "RtlGetNtGlobalFlags" ) )
                );
            if ( !rtl_get_nt_global_flags ) return {};

            while ( !( rtl_get_nt_global_flags[ 0 ] == 0x8B ||
                rtl_get_nt_global_flags[ 1 ] == 0x05 ||
                rtl_get_nt_global_flags[ 2 ] == 0x2A ) )
                rtl_get_nt_global_flags++;

            auto rel = *reinterpret_cast< std::int32_t* >( rtl_get_nt_global_flags + 3 );
            nt_global_flags_ptr = reinterpret_cast< std::uint32_t* >( rtl_get_nt_global_flags + 7 + rel );
            if ( !nt_global_flags_ptr )
                return { };
        }

        return nt_global_flags_ptr;
    }

    std::uint32_t* get_kd_debugger_lock( ) {
        static std::uint32_t* kd_debugger_lock_ptr = 0ull;
        if ( !kd_debugger_lock_ptr ) {
            auto kd_power_transition_ex = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "KdPowerTransitionEx" ) )
                );
            if ( !kd_power_transition_ex ) return {};

            while ( !( kd_power_transition_ex[ 0 ] == 0x48 ||
                kd_power_transition_ex[ 1 ] == 0x8D ||
                kd_power_transition_ex[ 2 ] == 0x0D ) )
                kd_power_transition_ex++;

            auto rel = *reinterpret_cast< std::int32_t* >( kd_power_transition_ex + 3 );
            kd_debugger_lock_ptr = reinterpret_cast< std::uint32_t* >( kd_power_transition_ex + 7 + rel );
            if ( !kd_debugger_lock_ptr )
                return { };
        }

        return kd_debugger_lock_ptr;
    }

    nt_status_t ps_remove_load_image_notify_routine( p_load_image_notify_routine notify_routine ) {
        static auto ps_remove_load_image_notify_routine = 0ull;
        if ( !ps_remove_load_image_notify_routine ) {
            ps_remove_load_image_notify_routine = nt::get_export( oxorany( "PsRemoveLoadImageNotifyRoutine" ) );
            if ( !ps_remove_load_image_notify_routine ) return {};
        }

        using function_t = nt_status_t( p_load_image_notify_routine );
        return reinterpret_cast< function_t* >( ps_remove_load_image_notify_routine )( notify_routine );
    }

    p_exception_routine virtual_unwind(
        std::uint32_t hand_flags,
        std::uint64_t image_base,
        std::uint64_t control_pc,
        runtime_function_t* function_entry,
        context_t* context_record,
        void** handler_data,
        std::uint64_t* establisher_frame,
        knonvolatile_context_pointers_t* context_pointers
    ) {
        static auto rtl_virtual_unwind = 0ull;

        if ( !rtl_virtual_unwind ) {
            rtl_virtual_unwind = nt::get_export( oxorany( "RtlVirtualUnwind" ) );
            if ( !rtl_virtual_unwind ) return nullptr;
        }

        using function_t = p_exception_routine(
            std::uint32_t, std::uint64_t, std::uint64_t, runtime_function_t*,
            context_t*, void**, std::uint64_t*, knonvolatile_context_pointers_t*
        );

        return reinterpret_cast< function_t* >( rtl_virtual_unwind )(
            hand_flags, image_base, control_pc, function_entry,
            context_record, handler_data, establisher_frame, context_pointers
            );
    }

    runtime_function_t* lookup_function_entry( std::uint64_t control_pc, std::uint64_t* image_base ) {
        static auto rtl_lookup_function_entry = 0ull;

        if ( !rtl_lookup_function_entry ) {
            rtl_lookup_function_entry = nt::get_export( oxorany( "RtlLookupFunctionEntry" ) );
            if ( !rtl_lookup_function_entry ) return nullptr;
        }

        using function_t = runtime_function_t * ( std::uint64_t, std::uint64_t*, void* );
        return reinterpret_cast< function_t* >( rtl_lookup_function_entry )( control_pc, image_base, nullptr );
    }

    nt_status_t ps_remove_create_thread_notify_routine( p_create_thread_notify_routine notify_routine ) {
        static auto ps_remove_create_thread_notify_routine = 0ull;
        if ( !ps_remove_create_thread_notify_routine ) {
            ps_remove_create_thread_notify_routine = nt::get_export( oxorany( "PsRemoveCreateThreadNotifyRoutine" ) );
            if ( !ps_remove_create_thread_notify_routine ) return {};
        }

        using function_t = nt_status_t( p_create_thread_notify_routine );
        return reinterpret_cast< function_t* >( ps_remove_create_thread_notify_routine )( notify_routine );
    }

    nt_status_t ex_unsubscribe_wnf_state_change( void* wnf_handle ) {
        static auto ex_unsubscribe_wnf_state_change = 0ull;
        if ( !ex_unsubscribe_wnf_state_change ) {
            ex_unsubscribe_wnf_state_change = nt::get_export( oxorany( "ExUnsubscribeWnfStateChange" ) );
            if ( !ex_unsubscribe_wnf_state_change ) return {};
        }

        using function_t = nt_status_t( void* );
        return reinterpret_cast< function_t* >( ex_unsubscribe_wnf_state_change )( wnf_handle );
    }

    nt_status_t ke_delay_execution_thread( char wait_mode, bool alertable, ularge_integer_t* interval ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeDelayExecutionThread" ) );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( char, bool, ularge_integer_t* );
        return reinterpret_cast< function_t* >( fn_address )( wait_mode, alertable, interval );
    }

    eprocess_t* ps_get_thread_process( ethread_t* thread ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "PsGetThreadProcess" ) );
            if ( !fn_address ) return {};
        }

        using function_t = eprocess_t * ( ethread_t* );
        return reinterpret_cast< function_t* >( fn_address )( thread );
    }

    nt_status_t ke_wait_for_single_object(
        void* object,
        long wait_reason,
        long wait_mode,
        bool alertable,
        int wait_duration
    ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "KeWaitForSingleObject" ) );
            if ( !function_address ) return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( * )(
            void*,
            long,
            long,
            bool,
            ularge_integer_t*
            );

        ularge_integer_t timeout{ };
        timeout.m_quad_part = wait_duration * -10000i64;
        return reinterpret_cast< function_t >( function_address )(
            object,
            wait_reason,
            wait_mode,
            alertable,
            &timeout
            );
    }

    nt_status_t nt_wait_for_keyed_event(
        void* keyed_event,
        void* key,
        bool alertable,
        int64_t* timeout
    ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "NtWaitForKeyedEvent" ) );
            if ( !function_address ) return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( * )(
            void*,
            void*,
            bool,
            int64_t*
            );

        return reinterpret_cast< function_t >( function_address )(
            keyed_event,
            key,
            alertable,
            timeout
            );
    }

    nt_status_t nt_release_keyed_event(
        void* keyed_event,
        void* key,
        bool alertable,
        int64_t* timeout
    ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "NtReleaseKeyedEvent" ) );
            if ( !function_address ) return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( * )(
            void*,
            void*,
            bool,
            int64_t*
            );

        return reinterpret_cast< function_t >( function_address )(
            keyed_event,
            key,
            alertable,
            timeout
            );
    }

    nt_status_t ex_query_wnf_state_data( void* wnf_struct, PULONG time_stamp, void* buffer, PULONG size ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "ExQueryWnfStateData" ) );
            if ( !function_address ) return {};
        }

        using function_t = nt_status_t( * )(
            void*,
            PULONG,
            void*,
            PULONG
            );

        return reinterpret_cast< function_t >( function_address )(
            wnf_struct,
            time_stamp,
            buffer,
            size
            );
    }

    long ke_release_semaphore(
        ksemaphore_t* semaphore,
        long increment,
        long adjustment,
        bool wait
    ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "KeReleaseSemaphore" ) );
            if ( !function_address ) return {};
        }

        using function_t = long ( * )(
            ksemaphore_t*,
            long,
            long,
            bool
            );

        return reinterpret_cast< function_t >( function_address )(
            semaphore,
            increment,
            adjustment,
            wait
            );
    }

    mdl_t* mm_allocate_pages_for_mdl(
        physical_address_t low_address,
        physical_address_t high_address,
        physical_address_t skip_bytes,
        size_t total_bytes
    ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "MmAllocatePagesForMdl" ) );
            if ( !function_address ) return nullptr;
        }

        using function_t = mdl_t * ( * )(
            physical_address_t,
            physical_address_t,
            physical_address_t,
            size_t
            );

        return reinterpret_cast< function_t >( function_address )(
            low_address,
            high_address,
            skip_bytes,
            total_bytes
            );
    }

    long ke_set_event(
        kevent_t* event,
        long increment,
        bool wait ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "KeSetEvent" ) );
            if ( !function_address ) return nt_status_t::unsuccessful;
        }

        using function_t = long( * )(
            kevent_t*,
            long,
            bool
            );

        return reinterpret_cast< function_t >( function_address )(
            event,
            increment,
            wait
            );
    }

    nt_status_t ex_subscribe_wnf_state_change(
        PVOID* wnfStruct,
        PCWNF_STATE_NAME stateName,
        ULONG eventMask,
        PULONG changeStamp,
        PVOID callback,
        PVOID callbackContext ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "ExSubscribeWnfStateChange" ) );
            if ( !function_address ) return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( * )(
            PVOID*,
            PCWNF_STATE_NAME,
            ULONG,
            PULONG,
            PVOID,
            PVOID
            );

        return reinterpret_cast< function_t >( function_address )(
            wnfStruct,
            stateName,
            eventMask,
            changeStamp,
            callback,
            callbackContext
            );
    }

    nt_status_t ob_reference_object_by_handle(
        void* handle,
        std::uint32_t desired_access,
        void* object_type,
        std::uint8_t access_mode,
        void** object,
        void* handle_information
    ) {
        static auto function_address = 0ull;
        if ( !function_address ) {
            function_address = nt::get_export( oxorany( "ObReferenceObjectByHandle" ) );
            if ( !function_address ) return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( * )(
            void*,
            std::uint32_t,
            void*,
            std::uint8_t,
            void**,
            void*
            );

        return reinterpret_cast< function_t >( function_address )(
            handle,
            desired_access,
            object_type,
            access_mode,
            object,
            handle_information
            );
    }

    std::uint8_t ke_get_current_irql( ) {
        static auto ke_get_current_irql = 0ull;
        if ( !ke_get_current_irql ) {
            ke_get_current_irql = nt::get_export( oxorany( "KeGetCurrentIrql" ) );
            if ( !ke_get_current_irql ) return {};
        }

        using function_t = std::uint8_t( );
        reinterpret_cast< function_t* >( ke_get_current_irql )( );
    }

    void ob_dereference_object( void* object ) {
        static auto ob_dereference_object = 0ull;
        if ( !ob_dereference_object ) {
            ob_dereference_object = nt::get_export( oxorany( "ObDereferenceObject" ) );
            if ( !ob_dereference_object ) return;
        }

        using function_t = void( void* );
        reinterpret_cast< function_t* >( ob_dereference_object )( object );
    }

    void* mm_allocate_independent_pages( std::size_t size ) {
        static void* mm_allocate_independent_pages = nullptr;
        if ( !mm_allocate_independent_pages ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) ) {
                return { };
            }

            mm_allocate_independent_pages = reinterpret_cast< void* >(
                nt::find_ida_pattern( page_section_base, page_section_size,
                    oxorany( "4C 8B DC 49 89 5B ? 45 89 4B ? 4D 89 43" ) )
                );
            if ( !mm_allocate_independent_pages ) {
                mm_allocate_independent_pages = reinterpret_cast< void* >(
                    nt::find_ida_pattern( page_section_base, page_section_size,
                        oxorany( "48 8B C4 48 89 58 ? 44 89 48 ? 55" ) )
                    );
                if ( !mm_allocate_independent_pages )
                    return {};
            }
        }

        if ( !mm_allocate_independent_pages )
            return nullptr;

        using function_t = void* ( std::uint64_t, int, std::uint64_t, unsigned int );
        return reinterpret_cast< function_t* >( mm_allocate_independent_pages )( size, -1, 0, 0 );
    }

    void mm_free_independent_pages( std::uint64_t independent_pages, std::size_t size ) {
        static void* mm_free_independent_pages = nullptr;
        if ( !mm_free_independent_pages ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) ) {
                return;
            }

            mm_free_independent_pages = reinterpret_cast< void* >(
                nt::find_ida_pattern( page_section_base, page_section_size,
                    oxorany( "48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 8B EC 48 83 EC ? 48 83 65 ? ? BE" ) )
                );
            if ( !mm_free_independent_pages ) {
                return;
            }
        }

        if ( !mm_free_independent_pages )
            return;

        using function_t = void( std::uint64_t, int );
        reinterpret_cast< function_t* >( mm_free_independent_pages )( independent_pages, size );
    }

    nt_status_t ps_get_process_exit_status( eprocess_t* process ) {
        static auto ps_get_process_exit_status = 0ull;
        if ( !ps_get_process_exit_status ) {
            ps_get_process_exit_status = nt::get_export( oxorany( "PsGetProcessExitStatus" ) );
            if ( !ps_get_process_exit_status ) return {};
        }

        using function_t = nt_status_t( eprocess_t* );
        return reinterpret_cast< function_t* >( ps_get_process_exit_status )( process );
    }

    nt_status_t hvl_query_connection( ) {
        static auto hvl_query_connection = 0ull;
        if ( !hvl_query_connection ) {
            hvl_query_connection = nt::get_export( oxorany( "HvlQueryConnection" ) );
            if ( !hvl_query_connection ) return {};
        }

        using function_t = nt_status_t( );
        return reinterpret_cast< function_t* >( hvl_query_connection )( );
    }

    teb_t* ps_get_current_thread_teb( ) {
        static auto ps_get_current_thread_teb = 0ull;
        if ( !ps_get_current_thread_teb ) {
            ps_get_current_thread_teb = nt::get_export( oxorany( "PsGetCurrentThreadTeb" ) );
            if ( !ps_get_current_thread_teb ) return {};
        }

        using function_t = teb_t * ( );
        return reinterpret_cast< function_t* >( ps_get_current_thread_teb )( );
    }

    bool ki_is_process_termination_requested( kthread_t* thread, nt_status_t* termination_status ) {
        static auto ki_is_process_termination_requested = 0ull;
        if ( !ki_is_process_termination_requested ) {
            ki_is_process_termination_requested = nt::scan_ida_pattern(
                oxorany( "48 83 EC ? 48 8B 05 ? ? ? ? 48 33 C4 48 89 44 24 ? 8B 41 ? C7 04 24" )
            );
            if ( !ki_is_process_termination_requested ) return false;
        }

        using function_t = bool( kthread_t*, nt_status_t* );
        return reinterpret_cast< function_t* >( ki_is_process_termination_requested )( thread, termination_status );
    }

    std::uint32_t get_previous_mode_offset( ) {
        static std::uint32_t previous_mode_offset = 0;
        if ( !previous_mode_offset ) {
            auto ex_get_previous_mode = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "ExGetPreviousMode" ) )
                );

            if ( !ex_get_previous_mode )
                return 0;

            while ( !( ex_get_previous_mode[ 0 ] == 0x0F &&
                ex_get_previous_mode[ 1 ] == 0xB6 &&
                ex_get_previous_mode[ 2 ] == 0x80 ) )
                ex_get_previous_mode++;

            previous_mode_offset = *reinterpret_cast< std::uint32_t* >( ex_get_previous_mode + 3 );
        }

        return previous_mode_offset;
    }

    std::uint8_t ex_get_previous_mode( ) {
        static std::uint64_t ex_get_previous_mode = 0;
        if ( !ex_get_previous_mode ) {
            ex_get_previous_mode = nt::get_export( oxorany( "ExGetPreviousMode" ) );
            if ( !ex_get_previous_mode )
                return 0;
        }

        using function_t = std::uint8_t( );
        return reinterpret_cast< function_t* >( ex_get_previous_mode )( );
    }

    std::uint32_t get_thread_to_process_offset( ) {
        static std::uint32_t thread_to_process_offset = 0;
        if ( !thread_to_process_offset ) {
            auto io_thread_to_process = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "IoThreadToProcess" ) )
                );

            if ( !io_thread_to_process )
                return 0;

            while ( !( io_thread_to_process[ 0 ] == 0x48 &&
                io_thread_to_process[ 1 ] == 0x8B &&
                io_thread_to_process[ 2 ] == 0x81 ) )
                io_thread_to_process++;

            thread_to_process_offset = *reinterpret_cast< std::uint32_t* >( io_thread_to_process + 3 );
        }

        return thread_to_process_offset;
    }

    std::uint32_t get_section_base_address_offset( ) {
        static std::uint32_t section_base_address_offset = 0;
        if ( !section_base_address_offset ) {
            auto ps_get_process_section_base_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsGetProcessSectionBaseAddress" ) )
                );

            if ( !ps_get_process_section_base_address )
                return { };

            while ( !( ps_get_process_section_base_address[ 0 ] == 0x48 ||
                ps_get_process_section_base_address[ 1 ] == 0x8B ||
                ps_get_process_section_base_address[ 2 ] == 0x81 ) )
                ps_get_process_section_base_address++;

            section_base_address_offset = *reinterpret_cast< std::uint32_t* >( ps_get_process_section_base_address + 3 );
        }

        return section_base_address_offset;
    }

    std::uint32_t get_process_id_offset( ) {
        static std::uint32_t process_id_offset = 0;
        if ( !process_id_offset ) {
            auto ps_get_process_id = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsGetProcessId" ) )
                );

            if ( !ps_get_process_id )
                return { };

            while ( !( ps_get_process_id[ 0 ] == 0x48 ||
                ps_get_process_id[ 1 ] == 0x8B ||
                ps_get_process_id[ 2 ] == 0x81 ) )
                ps_get_process_id++;

            process_id_offset = *reinterpret_cast< std::uint32_t* >( ps_get_process_id + 3 );
        }

        return process_id_offset;
    }

    std::uint32_t get_process_peb_offset( ) {
        static std::uint32_t process_peb_offset = 0;
        if ( !process_peb_offset ) {
            auto ps_get_process_peb = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsGetProcessPeb" ) )
                );

            if ( !ps_get_process_peb )
                return { };

            while ( !( ps_get_process_peb[ 0 ] == 0x48 ||
                ps_get_process_peb[ 1 ] == 0x8B ||
                ps_get_process_peb[ 2 ] == 0x81 ) )
                ps_get_process_peb++;

            process_peb_offset = *reinterpret_cast< std::uint32_t* >( ps_get_process_peb + 3 );
        }

        return process_peb_offset;
    }

    std::uint32_t get_thread_process_id_offset( ) {
        static std::uint32_t thread_process_id_offset = 0;
        if ( !thread_process_id_offset ) {
            auto ps_get_process_peb = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsGetThreadProcessId" ) )
                );

            if ( !ps_get_process_peb )
                return { };

            while ( !( ps_get_process_peb[ 0 ] == 0x48 ||
                ps_get_process_peb[ 1 ] == 0x8B ||
                ps_get_process_peb[ 2 ] == 0x81 ) )
                ps_get_process_peb++;

            thread_process_id_offset = *reinterpret_cast< std::uint32_t* >( ps_get_process_peb + 3 );
        }

        return thread_process_id_offset;
    }


    std::uint32_t get_image_file_name_offset( ) {
        static std::uint32_t image_file_name_offset = 0;
        if ( !image_file_name_offset ) {
            auto ps_get_process_image_file_name = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsGetProcessImageFileName" ) )
                );

            if ( !ps_get_process_image_file_name ) {
                return 0xfeedbeef;
            }

            while ( !( ps_get_process_image_file_name[ 0 ] == 0x48 &&
                ps_get_process_image_file_name[ 1 ] == 0x8D &&
                ps_get_process_image_file_name[ 2 ] == 0x81 ) ) {
                ps_get_process_image_file_name++;
            }

            image_file_name_offset = *reinterpret_cast< std::uint32_t* >( ps_get_process_image_file_name + 3 );
        }

        return image_file_name_offset;
    }

    std::uint8_t* get_ki_cpu_tracing_flags( ) {
        std::uint8_t* ki_cpu_tracing_flags_ptr = nullptr;
        if ( !ki_cpu_tracing_flags_ptr ) {
            auto ke_bug_check_ex = nt::get_export( oxorany( "KeBugCheckEx" ) );
            if ( !ke_bug_check_ex ) {
                return { };
            }

            std::uint64_t ki_cpu_tracing_flags = ke_bug_check_ex;
            while ( *reinterpret_cast< unsigned short* >( ki_cpu_tracing_flags ) != 0xE800 ) ki_cpu_tracing_flags++; ki_cpu_tracing_flags += 2;
            while ( *reinterpret_cast< unsigned short* >( ki_cpu_tracing_flags ) != 0xE800 ) ki_cpu_tracing_flags++; ki_cpu_tracing_flags++;
            ki_cpu_tracing_flags = ( ki_cpu_tracing_flags + 5 ) + *reinterpret_cast< int* >( ki_cpu_tracing_flags + 1 );
            while ( *reinterpret_cast< unsigned short* >( ki_cpu_tracing_flags ) != 0x05F7 ) ki_cpu_tracing_flags++;
            ki_cpu_tracing_flags = ( ki_cpu_tracing_flags + 10 ) + *reinterpret_cast< int* >( ki_cpu_tracing_flags + 2 );
            ki_cpu_tracing_flags_ptr = reinterpret_cast< std::uint8_t* >( ki_cpu_tracing_flags );
            if ( !ki_cpu_tracing_flags_ptr ) {
                return { };
            }
        }

        return ki_cpu_tracing_flags_ptr;
    }

    nt_status_t ke_set_system_service_callback( char* system_call_string, bool is_entry, std::uint64_t callback, void* callback_arg ) {
        static void* ke_set_system_service_callback = nullptr;
        if ( !ke_set_system_service_callback ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) ) {
                return { };
            }

            ke_set_system_service_callback = reinterpret_cast< void* >(
                nt::find_ida_pattern( page_section_base, page_section_size,
                    oxorany( "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 41 56 41 57 48 83 EC ? 33 FF 4D 8B F9" ) )
                );
            if ( !ke_set_system_service_callback ) {
                return { };
            }
        }

        using function_t = nt_status_t( char*, bool, std::uint64_t, void* );
        return reinterpret_cast< function_t* >( ke_set_system_service_callback )( system_call_string, is_entry, callback, callback_arg );
    }

    std::uint32_t* get_ki_dynamic_trace_mask_ptr( ) {
        static std::uint32_t* ki_dynamic_trace_mask_ptr = nullptr;
        if ( !ki_dynamic_trace_mask_ptr ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) ) {
                return nullptr;
            }

            auto ke_set_system_service_callback = reinterpret_cast< std::uint8_t* >(
                nt::find_ida_pattern( page_section_base, page_section_size,
                    oxorany( "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 41 56 41 57 48 83 EC ? 33 FF 4D 8B F9" ) )
                );
            if ( !ke_set_system_service_callback ) {
                return nullptr;
            }

            while ( ke_set_system_service_callback[ 0 ] != 0xF0 ||
                ke_set_system_service_callback[ 1 ] != 0x09 ||
                ke_set_system_service_callback[ 2 ] != 0x05 )
                ke_set_system_service_callback++;

            auto rel = *reinterpret_cast< std::int32_t* >( ke_set_system_service_callback + 3 );
            auto ki_dynamic_trace_mask = ke_set_system_service_callback + 7 + rel;

            ki_dynamic_trace_mask_ptr = reinterpret_cast< std::uint32_t* >( ki_dynamic_trace_mask );
        }

        return ki_dynamic_trace_mask_ptr;
    }

    std::uint32_t rand( ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "RtlRandomEx" ) );
            if ( !fn_address ) return {};
        }

        unsigned int low = *reinterpret_cast< unsigned int* >( 0xFFFFF78000000000 );
        unsigned int mul = *reinterpret_cast< unsigned int* >( 0xFFFFF78000000004 );
        auto seed = ( ( std::uint64_t )( low ) * ( uint64_t )( mul ) ) >> 24;

        using function_t = std::uint32_t( unsigned long* );
        return reinterpret_cast< function_t* >( fn_address )( ( unsigned long* )&seed );
    }

    __int64 ps_query_thread_start_address( ethread_t* a1 ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::scan_ida_pattern( oxorany( "F7 41 ? ? ? ? ? 4C 8B C9" ) );
            if ( !fn_address ) {
                return { };
            }
        }

        using function_t = __int64( ethread_t*, int );
        return reinterpret_cast< function_t* >( fn_address )( a1, 0 );
    }

    __int64 ps_enum_process_threads( eprocess_t* process, __int64( *callback )( ethread_t*, void*, void* ), void* parameter ) {
        static auto ps_enum_process_threads = 0ull;
        if ( !ps_enum_process_threads ) {
            std::uint64_t page_section_base;
            std::uint64_t page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) ) {
                return { };
            }

            ps_enum_process_threads = nt::find_ida_pattern(
                page_section_base,
                page_section_size,
                oxorany( "48 8B C4 48 89 58 ? 48 89 68 ? 48 89 70 ? 48 89 78 ? 41 56 48 83 EC ? 33 FF 4C 8B F2 33 D2" ) );
            if ( !ps_enum_process_threads ) {
                return { };
            }
        }

        using function_t = __int64( eprocess_t*, __int64( __fastcall* )( ethread_t*, void*, void* ), void* );
        return reinterpret_cast< function_t* >( ps_enum_process_threads )( process, callback, parameter );
    }

    std::uint32_t ke_query_max_processor_count( ) {
        static auto fn_ke_query_max_processor_count = 0ull;
        if ( !fn_ke_query_max_processor_count ) {
            fn_ke_query_max_processor_count = nt::get_export( oxorany( "KeQueryMaximumProcessorCountEx" ) );
            if ( !fn_ke_query_max_processor_count ) return {};
        }

        using function_t = std::uint32_t( );
        return reinterpret_cast< function_t* >( fn_ke_query_max_processor_count )( );
    }

    std::uint32_t ke_get_current_processor_number( ) {
        static auto fn_ke_get_current_processor_number = 0ull;
        if ( !fn_ke_get_current_processor_number ) {
            fn_ke_get_current_processor_number = nt::get_export( oxorany( "KeGetCurrentProcessorNumberEx" ) );
            if ( !fn_ke_get_current_processor_number ) return {};
        }

        using function_t = std::uint32_t( __int64 );
        return reinterpret_cast< function_t* >( fn_ke_get_current_processor_number )( 0 );
    }

    std::uint32_t ke_query_active_processor_count_ex( ) {
        static auto ke_query_active_processor_count_ex = 0ull;
        if ( !ke_query_active_processor_count_ex ) {
            ke_query_active_processor_count_ex = nt::get_export( oxorany( "KeQueryActiveProcessorCountEx" ) );
            if ( !ke_query_active_processor_count_ex ) return {};
        }

        using function_t = std::uint32_t( std::uint32_t );
        return reinterpret_cast< function_t* >( ke_query_active_processor_count_ex )( 0xFFFF );
    }

    eprocess_t* io_get_current_process( ) {
        static auto io_get_current_process = 0ull;
        if ( !io_get_current_process ) {
            io_get_current_process = nt::get_export( oxorany( "IoGetCurrentProcess" ) );
            if ( !io_get_current_process ) return {};
        }

        using function_t = eprocess_t * ( );
        return reinterpret_cast< function_t* >( io_get_current_process )( );
    }

    eprocess_t* ps_get_current_process( ) {
        static auto ps_get_current_process = 0ull;
        if ( !ps_get_current_process ) {
            ps_get_current_process = nt::get_export( oxorany( "PsGetCurrentProcess" ) );
            if ( !ps_get_current_process ) return {};
        }

        using function_t = eprocess_t * ( );
        return reinterpret_cast< function_t* >( ps_get_current_process )( );
    }

    void* ke_register_nmi_callback( auto callback_routine, void* context ) {
        static auto ke_register_nmi_callback = 0ull;
        if ( !ke_register_nmi_callback ) {
            ke_register_nmi_callback = nt::get_export( oxorany( "KeRegisterNmiCallback" ) );
            if ( !ke_register_nmi_callback ) return {};
        }

        using function_t = void* ( PNMI_CALLBACK, void* );
        return reinterpret_cast< function_t* >( ke_register_nmi_callback )( reinterpret_cast< PNMI_CALLBACK >( callback_routine ), context );
    }

    void ke_initialize_affinity_ex( kaffinity_ex_t* affinity ) {
        static auto ke_initialize_affinity_ex = 0ull;
        if ( !ke_initialize_affinity_ex ) {
            ke_initialize_affinity_ex = nt::get_export( oxorany( "KeInitializeAffinityEx" ) );
            if ( !ke_initialize_affinity_ex ) return;
        }

        using function_t = void( kaffinity_ex_t* affinity );
        reinterpret_cast< function_t* >( ke_initialize_affinity_ex )( affinity );
    }

    void ke_add_processor_affinity_ex( kaffinity_ex_t* affinity, int num ) {
        static auto ke_add_processor_affinity_ex = 0ull;
        if ( !ke_add_processor_affinity_ex ) {
            ke_add_processor_affinity_ex = nt::get_export( oxorany( "KeAddProcessorAffinityEx" ) );
            if ( !ke_add_processor_affinity_ex ) return;
        }

        using function_t = void( kaffinity_ex_t*, int );
        reinterpret_cast< function_t* >( ke_add_processor_affinity_ex )( affinity, num );
    }

    void hal_send_nmi( kaffinity_ex_t* affinity ) {
        static auto hal_send_nmi = 0ull;
        if ( !hal_send_nmi ) {
            hal_send_nmi = nt::get_export( oxorany( "HalSendNMI" ) );
            if ( !hal_send_nmi ) return;
        }

        using function_t = void( kaffinity_ex_t* );
        reinterpret_cast< function_t* >( hal_send_nmi )( affinity );
    }

    object_type_t* ex_callback_object_type( ) {
        static auto ex_callback_object_type_ptr = 0ull;
        if ( !ex_callback_object_type_ptr ) {
            ex_callback_object_type_ptr = nt::get_export( oxorany( "ExCallbackObjectType" ) );
            if ( !ex_callback_object_type_ptr ) return nullptr;
        }

        return *reinterpret_cast< object_type_t** >( ex_callback_object_type_ptr );
    }

    object_type_t* io_file_object_type( ) {
        static auto io_file_object_type_ptr = 0ull;
        if ( !io_file_object_type_ptr ) {
            io_file_object_type_ptr = nt::get_export( oxorany( "IoFileObjectType" ) );
            if ( !io_file_object_type_ptr ) return nullptr;
        }

        return *reinterpret_cast< object_type_t** >( io_file_object_type_ptr );
    }

    object_type_t* io_device_object_type( ) {
        static auto io_device_object_type_ptr = 0ull;
        if ( !io_device_object_type_ptr ) {
            io_device_object_type_ptr = nt::get_export( oxorany( "IoDeviceObjectType" ) );
            if ( !io_device_object_type_ptr ) return nullptr;
        }

        return *reinterpret_cast< object_type_t** >( io_device_object_type_ptr );
    }

    object_type_t* ps_process_type( ) {
        static auto ps_process_type = 0ull;
        if ( !ps_process_type ) {
            ps_process_type = nt::get_export( oxorany( "PsProcessType" ) );
            if ( !ps_process_type ) return nullptr;
        }

        return *reinterpret_cast< object_type_t** >( ps_process_type );
    }

    __int64 __fastcall mi_lock_page_table_page( mmpfn_t* pfn_entry, int a2 ) {
        static auto mi_lock_page_table_page = 0ull;
        if ( !mi_lock_page_table_page ) {
            mi_lock_page_table_page = nt::scan_ida_pattern( oxorany( "40 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC ? 45 33 FF" ) );
            if ( !mi_lock_page_table_page ) {
                mi_lock_page_table_page = nt::scan_ida_pattern( oxorany( "40 53 56 57 41 54 41 56 41 57 48 83 EC" ) );
                if ( !mi_lock_page_table_page ) return 0;
            }
        }

        using function_t = __int64( mmpfn_t*, int );
        return reinterpret_cast< function_t* >( mi_lock_page_table_page )( pfn_entry, a2 );
    }

    void ob_un_register_callbacks( void* handle ) {
        static auto ob_un_register_callbacks = 0ull;
        if ( !ob_un_register_callbacks ) {
            ob_un_register_callbacks = nt::get_export( oxorany( "ObUnRegisterCallbacks" ) );
            if ( !ob_un_register_callbacks ) return;
        }

        using function_t = nt_status_t( void* );
        reinterpret_cast< function_t* >( ob_un_register_callbacks )( handle );
    }

    nt_status_t ke_deregister_nmi_callback( void* handle ) {
        static auto ke_deregister_nmi_callback = 0ull;
        if ( !ke_deregister_nmi_callback ) {
            ke_deregister_nmi_callback = nt::get_export( oxorany( "KeDeregisterNmiCallback" ) );
            if ( !ke_deregister_nmi_callback ) return {};
        }

        using function_t = nt_status_t( void* );
        return reinterpret_cast< function_t* >( ke_deregister_nmi_callback )( handle );
    }

    std::uint64_t get_kprcb( int processor ) {
        static void* fn_ke_get_prcb = nullptr;
        if ( !fn_ke_get_prcb ) {
            fn_ke_get_prcb = reinterpret_cast< void* >(
                nt::scan_ida_pattern( oxorany( "8B 05 ? ? ? ? 3B C8 73 ? 8B C1" ) ) );
            if ( !fn_ke_get_prcb ) return {};
        }

        using function_t = std::uint64_t( int );
        return reinterpret_cast< function_t* >( fn_ke_get_prcb )( processor );
    }

    eprocess_t* io_thread_to_process( ethread_t* thread ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "IoThreadToProcess" ) );
            if ( !fn_address ) return {};
        }

        using function_t = eprocess_t * ( ethread_t* );
        return reinterpret_cast< function_t* >( fn_address )( thread );
    }

    ethread_t* ps_get_current_thread( ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "PsGetCurrentThread" ) );
            if ( !fn_address ) return {};
        }

        using function_t = ethread_t * ( );
        return reinterpret_cast< function_t* >( fn_address )( );
    }

    void* mm_get_system_routine_address( unicode_string_t* system_routine_name ) {
        static auto mm_get_system_routine_address = 0ull;
        if ( !mm_get_system_routine_address ) {
            mm_get_system_routine_address = nt::get_export( oxorany( "MmGetSystemRoutineAddress" ) );
            if ( !mm_get_system_routine_address ) return {};
        }

        using function_t = void* ( unicode_string_t* );
        return reinterpret_cast< function_t* >( mm_get_system_routine_address )( system_routine_name );
    }

    kthread_t* ke_get_current_thread( ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeGetCurrentThread" ) );
            if ( !fn_address ) return {};
        }

        using function_t = kthread_t * ( );
        return reinterpret_cast< function_t* >( fn_address )( );
    }

    nt_status_t zw_allocate_virtual_memory(
        HANDLE process_handle,
        std::uint64_t* base_address,
        PSIZE_T region_size,
        ULONG allocation_type,
        ULONG protect ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "ZwAllocateVirtualMemory" ) );
            if ( !fn_address ) return {};
        }

        void* alloc_address;
        using function_t = nt_status_t( HANDLE, void**, ULONG_PTR, PSIZE_T, ULONG, ULONG );
        auto result = reinterpret_cast< function_t* >( fn_address )
            ( process_handle, &alloc_address, 0, region_size, allocation_type, protect );

        if ( base_address )
            *base_address = reinterpret_cast
            < std::uint64_t >( alloc_address );

        return result;
    }

    std::uint64_t ke_ipi_generic_call( kipi_broadcast_worker* ipi_broadcast_worker, std::uint64_t argument ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeIpiGenericCall" ) );
            if ( !fn_address ) return {};
        }

        using function_t = std::uint64_t( kipi_broadcast_worker*, std::uint64_t );
        return reinterpret_cast< function_t* >( fn_address )( ipi_broadcast_worker, argument );
    }

    void ke_clear_event( kevent_t* event ) {
        static auto ke_clear_event = 0ull;
        if ( !ke_clear_event ) {
            ke_clear_event = nt::get_export( oxorany( "KeClearEvent" ) );
            if ( !ke_clear_event ) return;
        }

        using function_t = void( kevent_t* );
        reinterpret_cast< function_t* >( ke_clear_event )( event );
    }

    void rtl_capture_context( context_t* context ) {
        static auto rtl_capture_context = 0ull;
        if ( !rtl_capture_context ) {
            rtl_capture_context = nt::get_export( oxorany( "RtlCaptureContext" ) );
            if ( !rtl_capture_context ) return;
        }

        using function_t = void( context_t* );
        reinterpret_cast< function_t* >( rtl_capture_context )( context );
    }

    void ke_set_affinity_thread( kthread_t* thread, kaffinity_ex_t* affinity ) {
        static auto ke_set_affinity_thread = 0ull;
        if ( !ke_set_affinity_thread ) {
            ke_set_affinity_thread = nt::get_export( oxorany( "KeSetAffinityThread" ) );
            if ( !ke_set_affinity_thread ) return;
        }

        using function_t = void( kthread_t*, kaffinity_ex_t* );
        reinterpret_cast< function_t* >( ke_set_affinity_thread )( thread, affinity );
    }

    void ke_query_affinity_thread( kthread_t* thread, kaffinity_ex_t* affinity ) {
        static auto ke_query_affinity_thread = 0ull;
        if ( !ke_query_affinity_thread ) {
            ke_query_affinity_thread = nt::get_export( oxorany( "KeQueryAffinityThread" ) );
            if ( !ke_query_affinity_thread ) return;
        }

        using function_t = void( kthread_t*, kaffinity_ex_t* );
        reinterpret_cast< function_t* >( ke_query_affinity_thread )( thread, affinity );
    }

    void ke_initialize_event( kevent_t* event, long type, bool state ) {
        static auto ke_initialize_event = 0ull;
        if ( !ke_initialize_event ) {
            ke_initialize_event = nt::get_export( oxorany( "KeInitializeEvent" ) );
            if ( !ke_initialize_event ) return;
        }

        using function_t = void( kevent_t*, long, bool );
        reinterpret_cast< function_t* >( ke_initialize_event )( event, type, state );
    }

    void ke_initialize_mutex( kmutant_t* mutex, std::uint32_t level ) {
        static auto ke_initialize_mutex = 0ull;
        if ( !ke_initialize_mutex ) {
            ke_initialize_mutex = nt::get_export( oxorany( "KeInitializeMutex" ) );
            if ( !ke_initialize_mutex ) return;
        }

        using function_t = void( kmutant_t*, std::uint32_t );
        reinterpret_cast< function_t* >( ke_initialize_mutex )( mutex, level );
    }

    long ke_release_mutex( kmutant_t* mutex, bool wait ) {
        static auto ke_release_mutex = 0ull;
        if ( !ke_release_mutex ) {
            ke_release_mutex = nt::get_export( oxorany( "KeReleaseMutex" ) );
            if ( !ke_release_mutex ) return {};
        }

        using function_t = long( kmutant_t*, bool );
        return reinterpret_cast< function_t* >( ke_release_mutex )( mutex, wait );
    }

    kprcb_t* ke_get_current_prcb( ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeGetCurrentPrcb" ) );
            if ( !fn_address ) return {};
        }

        using function_t = kprcb_t * ( );
        return reinterpret_cast< function_t* >( fn_address )( );
    }

    int rtl_compare_unicode_string(
        unicode_string_t* string1,
        unicode_string_t* string2,
        bool case_insensitive
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "RtlCompareUnicodeString" ) );
            if ( !fn_address ) return 0;
        }

        using function_t = int( * )(
            unicode_string_t* string1,
            unicode_string_t* string2,
            bool case_insensitive
            );

        return reinterpret_cast< function_t >( fn_address )(
            string1,
            string2,
            case_insensitive
            );
    }

    nt_status_t ps_set_create_thread_notify_routine( p_create_thread_notify_routine callback_routine ) {
        static std::uint8_t* fn_address = nullptr;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsSetCreateThreadNotifyRoutine" ) )
                );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( __stdcall* )( p_create_thread_notify_routine );
        auto fn = reinterpret_cast< function_t >( fn_address );

        return fn( callback_routine );
    }

    void* ke_register_bound_callback( p_bound_callback callback_routine ) {
        static std::uint8_t* fn_address = nullptr;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "KeRegisterBoundCallback" ) )
                );
            if ( !fn_address ) return {};
        }

        using function_t = void* ( __stdcall* )( p_bound_callback );
        auto fn = reinterpret_cast< function_t >( fn_address );

        return fn( callback_routine );
    }

    nt_status_t ps_set_load_image_notify_routine( p_load_image_notify_routine callback_routine ) {
        static std::uint8_t* fn_address = nullptr;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsSetLoadImageNotifyRoutine" ) )
                );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( __stdcall* )( p_load_image_notify_routine );
        auto fn = reinterpret_cast< function_t >( fn_address );
        return fn( callback_routine );
    }

    nt_status_t ps_set_create_process_notify_routine( p_create_process_notify_routine callback_routine, bool remove ) {
        static std::uint8_t* fn_address = nullptr;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsSetCreateProcessNotifyRoutine" ) )
                );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( __stdcall* )( p_create_process_notify_routine, BOOLEAN );
        auto fn = reinterpret_cast< function_t >( fn_address );

        return fn( callback_routine, remove ? TRUE : FALSE );
    }

    std::uint64_t exf_release_push_lock( std::uint64_t* spin_lock ) {
        static std::uint8_t* fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "ExfReleasePushLock" ) ) );
            if ( !fn_address ) return { };
        }

        using function_t = std::uint64_t( std::uint64_t* );
        return reinterpret_cast< function_t* >( fn_address )( spin_lock );
    }

    std::uint64_t* ke_ab_post_release( std::uint64_t spin_lock ) {
        static std::uint8_t* fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "ExFetchLicenseData" ) ) );
            if ( !fn_address ) return { };
        }

        while ( fn_address[ 0x0 ] != 0xE8
            || fn_address[ 0x1 ] != 0x5F
            || fn_address[ 0x2 ] != 0x6F )
            fn_address++;

        auto rel = *reinterpret_cast< std::int32_t* >( fn_address + 1 );
        auto ke_ab_preacquire = reinterpret_cast< std::uint64_t >( fn_address + 5 + rel );

        using function_t = std::uint64_t* ( std::uint64_t );
        return reinterpret_cast< function_t* >( ke_ab_preacquire )( spin_lock );
    }

    std::uint64_t* exf_acquire_push_lock_exclusive_ex( std::uint64_t* spin_lock, std::uint64_t* thread_lock, std::uint64_t spin_lock2 ) {
        static std::uint8_t* fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "ExfAcquirePushLockExclusive" ) ) );
            if ( !fn_address ) return { };
        }

        while ( fn_address[ 0x0 ] != 0xE8 )
            fn_address++;

        std::int32_t relative_offset = *reinterpret_cast< std::int32_t* >( fn_address + 1 );
        std::uint64_t exf_acquire_push_lock_exclusive_ex = reinterpret_cast< std::uint64_t >( fn_address + 5 + relative_offset );

        using function_t = std::uint64_t* ( std::uint64_t*, std::uint64_t*, std::uint64_t );
        return reinterpret_cast< function_t* >( exf_acquire_push_lock_exclusive_ex )( spin_lock, thread_lock, spin_lock2 );
    }

    std::uint64_t* ke_ab_pre_acquire( std::uint64_t* spin_lock, int priority, char a3 ) {
        static std::uint8_t* fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsRegisterAltSystemCallHandler" ) ) );
            if ( !fn_address ) return { };
        }

        while ( fn_address[ 0x0 ] != 0xE8
            || fn_address[ 0x1 ] != 0x85
            || fn_address[ 0x2 ] != 0xC0 )
            fn_address++;

        std::int32_t relative_offset = *reinterpret_cast< std::int32_t* >( fn_address + 1 );
        std::uint64_t ke_ab_preacquire = reinterpret_cast< std::uint64_t >( fn_address + 5 + relative_offset );

        using function_t = std::uint64_t* ( std::uint64_t*, int, char );
        return reinterpret_cast< function_t* >( ke_ab_preacquire )( spin_lock, priority, a3 );
    }

    nt_status_t ob_close_handle( void* handle, std::uint8_t previous_mode ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "ObCloseHandle" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t( void*, std::uint8_t );
        return reinterpret_cast< function_t* >( fn_address )( handle, previous_mode );
    }

    nt_status_t zw_set_information_process( void* handle, int process_information_class, void* process_information, std::uint32_t process_information_length ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "ZwSetInformationProcess" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t( void*, int, void*, std::uint32_t );
        return reinterpret_cast< function_t* >( fn_address )( handle, process_information_class, process_information, process_information_length );
    }

    nt_status_t zw_open_process( void* handle, std::uint8_t desired_access, object_attributes_t* object_attributes, client_id_t* client_id ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "ZwOpenProcess" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t( void*, std::uint8_t, object_attributes_t*, client_id_t* );
        return reinterpret_cast< function_t* >( fn_address )( handle, desired_access, object_attributes, client_id );
    }

    std::uint64_t get_ps_alt_system_call_registeration_lock( ) {
        static std::uint8_t* fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsRegisterAltSystemCallHandler" ) ) );
            if ( !fn_address ) return { };
        }

        while ( fn_address[ 0x0 ] != 0x4C
            || fn_address[ 0x1 ] != 0x8D
            || fn_address[ 0x2 ] != 0x35 )
            fn_address++;

        return *reinterpret_cast< std::uint64_t* >(
            &fn_address[ 0x7 ] + *reinterpret_cast< std::int32_t* >( &fn_address[ 0x3 ] ) );
    }

    std::uint64_t get_ps_alt_system_call_handlers( ) {
        static std::uint8_t* fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "PsRegisterAltSystemCallHandler" ) ) );
            if ( !fn_address ) return { };
        }

        while ( fn_address[ 0x0 ] != 0x48
            || fn_address[ 0x1 ] != 0x8B
            || fn_address[ 0x2 ] != 0x3D )
            fn_address++;

        return *reinterpret_cast< std::uint64_t* >(
            &fn_address[ 0x7 ] + *reinterpret_cast< std::int32_t* >( &fn_address[ 0x3 ] ) );
    }

    mmpfn_t* get_mm_pfn_database( ) {
        static std::uint8_t* fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< std::uint8_t* >(
                nt::get_export( oxorany( "KeCapturePersistentThreadState" ) ) );
            if ( !fn_address ) return { };
        }

        while ( fn_address[ 0x0 ] != 0x48
            || fn_address[ 0x1 ] != 0x8B
            || fn_address[ 0x2 ] != 0x05 )
            fn_address++;

        return *reinterpret_cast< mmpfn_t** >(
            &fn_address[ 0x7 ] + *reinterpret_cast< std::int32_t* >( &fn_address[ 0x3 ] ) );
    }

    physical_memory_range_t* mm_get_physical_memory_ranges( ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmGetPhysicalMemoryRanges" ) );
            if ( !fn_address ) return nullptr;
        }

        using function_t = physical_memory_range_t * ( void );
        return reinterpret_cast< function_t* >( fn_address )( );
    }

    std::uintptr_t hal_private_dispatch_table( ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "HalPrivateDispatchTable" ) );
            if ( !fn_address ) return 0;
        }

        return *reinterpret_cast< std::uintptr_t* >( fn_address );
    }

    void* ps_get_process_section_base_address( eprocess_t* process ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "PsGetProcessSectionBaseAddress" ) );
            if ( !fn_address ) return nullptr;
        }

        using function_t = void* (
            eprocess_t* process
            );

        return reinterpret_cast< function_t* >( fn_address )( process );
    }

    void ke_unstack_detach_process(
        kapc_state_t* apc_state
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeUnstackDetachProcess" ) );
            if ( !fn_address ) return;
        }

        using function_t = void(
            kapc_state_t* apc_state
            );

        reinterpret_cast< function_t* >( fn_address ) ( apc_state );
    }

    hal_private_dispatch_t* get_hal_private_dispatch( ) {
        static hal_private_dispatch_t* hal_private_dispatch{ };
        if ( !hal_private_dispatch ) {
            hal_private_dispatch = reinterpret_cast
                < hal_private_dispatch_t* >( nt::get_export( oxorany( "HalPrivateDispatchTable" ) ) );
            if ( !hal_private_dispatch )
                return { };
        }

        return hal_private_dispatch;
    }

    void ke_stack_attach_process(
        eprocess_t* process,
        kapc_state_t* apc_state
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeStackAttachProcess" ) );
            if ( !fn_address ) return;
        }

        using function_t = void(
            eprocess_t* process,
            kapc_state_t* apc_state
            );

        reinterpret_cast< function_t* >( fn_address ) (
            process,
            apc_state
            );
    }

    mdl_t* io_allocate_mdl(
        void* virtual_address,
        std::size_t length,
        bool secondary_buffer,
        bool charge_quota,
        iop_irp_t* irp
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "IoAllocateMdl" ) );
            if ( !fn_address ) return {};
        }

        using function_t = mdl_t * (
            void* virtual_address,
            std::size_t length,
            bool secondary_buffer,
            bool charge_quota,
            iop_irp_t* irp
            );

        return reinterpret_cast< function_t* >( fn_address ) (
            virtual_address,
            length,
            secondary_buffer,
            charge_quota,
            irp );
    }

    void mm_build_mdl_for_non_paged_pool(
        mdl_t* mdl
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmBuildMdlForNonPagedPool" ) );
            if ( !fn_address ) return;
        }

        using function_t = void(
            mdl_t* mdl
            );

        reinterpret_cast< function_t* >( fn_address ) ( mdl );
    }


    void* mm_map_locked_pages(
        mdl_t* mdl,
        std::uint8_t access_mode
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmMapLockedPages" ) );
            if ( !fn_address ) return {};
        }

        using function_t = void* (
            mdl_t* mdl,
            std::uint8_t access_mode
            );

        return reinterpret_cast< function_t* >( fn_address ) (
            mdl,
            access_mode );
    }

    void mm_probe_and_lock_pages(
        mdl_t* mdl,
        std::uint8_t access_mode,
        std::uint32_t operation
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmProbeAndLockPages" ) );
            if ( !fn_address ) return;
        }

        using function_t = void(
            mdl_t* mdl,
            std::uint8_t access_mode,
            std::uint32_t operation
            );

        reinterpret_cast< function_t* >( fn_address ) (
            mdl,
            access_mode,
            operation );
    }

    void* mm_map_locked_pages_specify_cache( mdl_t* mdl,
        std::uint8_t access_mode,
        std::uint32_t cache_type,
        void* base_address,
        bool bug_check_on_failure,
        std::uint32_t priority
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmMapLockedPagesSpecifyCache" ) );
            if ( !fn_address ) return {};
        }

        using function_t = void* (
            mdl_t* mdl,
            std::uint8_t access_mode,
            std::uint32_t cache_type,
            void* base_address,
            bool bug_check_on_failure,
            std::uint32_t priority
            );

        return reinterpret_cast< function_t* >( fn_address ) (
            mdl,
            access_mode,
            cache_type,
            base_address,
            bug_check_on_failure,
            priority );
    }

    nt_status_t mm_protect_mdl_system_address( mdl_t* mdl, std::uint32_t new_protect ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmProtectMdlSystemAddress" ) );
            if ( !fn_address ) return {};
        }
        using function_t = nt_status_t(
            mdl_t* mdl,
            std::uint32_t new_protect
        );

        return reinterpret_cast< function_t* >( fn_address ) (
            mdl,
            new_protect );
    }

    void mm_unmap_locked_pages( void* base_address, mdl_t* mdl ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmUnmapLockedPages" ) );
            if ( !fn_address ) return;
        }
        using function_t = void(
            void* base_address,
            mdl_t* mdl
            );
        reinterpret_cast< function_t* >( fn_address ) (
            base_address,
            mdl );
    }

    void mm_unlock_pages( mdl_t* mdl ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmUnlockPages" ) );
            if ( !fn_address ) return;
        }
        using function_t = void( mdl_t* mdl );
        reinterpret_cast< function_t* >( fn_address )( mdl );
    }

    void io_free_mdl( mdl_t* mdl ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "IoFreeMdl" ) );
            if ( !fn_address ) return;
        }
        using function_t = void( mdl_t* mdl );
        reinterpret_cast< function_t* >( fn_address )( mdl );
    }

    void mm_unmap_io_space(
        void* base_address,
        std::size_t number_of_bytes
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmUnmapIoSpace" ) );
            if ( !fn_address ) return;
        }

        using function_t = void(
            void* base_address,
            std::size_t number_of_bytes
            );

        reinterpret_cast< function_t* >( fn_address ) (
            base_address,
            number_of_bytes );
    }

    template<class... args_t>
    std::int8_t dbg_print( const char* format, args_t... va_args ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "DbgPrintEx" ) );
            if ( !fn_address ) return 0;
        }

        using function_t = std::int32_t( std::uint32_t flag, std::uint32_t level,
            const char* format, args_t... va_args );
        return reinterpret_cast< function_t* >( fn_address )( 0, 0, format, va_args... ) ==
            nt_status_t::success;
    }

    void* map_io_space_ex(
        physical_address_t physical_address,
        std::size_t number_of_bytes,
        std::uint32_t protect = 0x04
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmMapIoSpaceEx" ) );
            if ( !fn_address ) return { };
        }

        using function_t = void* (
            physical_address_t physical_address,
            std::size_t number_of_bytes,
            std::uint32_t protect
            );

        return reinterpret_cast< function_t* >( fn_address ) (
            physical_address,
            number_of_bytes,
            protect );
    }

    void ke_flush_entire_tb( bool invalidate, bool all_processors ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeFlushEntireTb" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( * )( bool invalidate, bool all_processors );
        reinterpret_cast< function_t >( fn_address )( invalidate, all_processors );
    }

    void ke_invalidate_all_caches( ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeInvalidateAllCaches" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( * )( );
        reinterpret_cast< function_t >( fn_address )( );
    }

    void ke_flush_single_tb( std::uintptr_t address, bool all_processors, bool invalidate ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "KeFlushSingleTb" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( * )( std::uintptr_t address, bool all_processors, bool invalidate );
        reinterpret_cast< function_t >( fn_address )( address, all_processors, invalidate );
    }

    physical_address_t mm_get_physical_address( void* virtual_address ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmGetPhysicalAddress" ) );
            if ( !fn_address ) return { };
        }

        using function_t = physical_address_t( * )( void* virtual_address );
        return reinterpret_cast< function_t >( fn_address )( virtual_address );
    }

    ethread_t* ps_lookup_thread_by_tid( std::uint32_t thread_id ) {
        static void* ps_lookup_thread_by_tid = nullptr;
        if ( !ps_lookup_thread_by_tid ) {
            ps_lookup_thread_by_tid = reinterpret_cast< void* >(
                nt::get_export(
                    oxorany( "PsLookupThreadByThreadId" )
                )
                );

            if ( !ps_lookup_thread_by_tid )
                return nullptr;
        }

        ethread_t* thread = nullptr;
        using function_t = nt_status_t( * )( HANDLE thread_id, ethread_t** thread );
        auto status = reinterpret_cast< function_t >( ps_lookup_thread_by_tid )(
            reinterpret_cast< HANDLE >( thread_id ),
            &thread
            );

        if ( !status ) {
            return thread;
        }

        return nullptr;
    }

    eprocess_t* ps_lookup_process_by_pid( std::uint32_t process_id ) {
        static void* fn_ps_lookup_process_by_pid = nullptr;
        if ( !fn_ps_lookup_process_by_pid ) {
            fn_ps_lookup_process_by_pid = reinterpret_cast< void* >(
                nt::get_export(
                    oxorany( "PsLookupProcessByProcessId" )
                )
                );

            if ( !fn_ps_lookup_process_by_pid )
                return nullptr;
        }

        eprocess_t* process = nullptr;
        using function_t = nt_status_t( * )( HANDLE process_id, eprocess_t** process );
        auto status = reinterpret_cast< function_t >( fn_ps_lookup_process_by_pid )(
            reinterpret_cast< HANDLE >( process_id ),
            &process
            );

        if ( !status ) {
            return process;
        }

        return nullptr;
    }

    void* get_pte_address( std::uint64_t address ) {
        static void* fn_address = nullptr;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< void* >(
                nt::scan_ida_pattern( "48 C1 E9 ? 48 B8 ? ? ? ? ? ? ? ? 48 23 C8 48 B8 ? ? ? ? ? ? ? ? 48 03 C1" )
                );
        }

        if ( !fn_address )
            return nullptr;

        using function_t = void* ( * )( std::uint64_t address );
        return reinterpret_cast< function_t >( fn_address )( address );
    }

    void* get_pde_address( std::uint64_t address ) {
        static void* fn_address = nullptr;
        if ( !fn_address ) {
            fn_address = reinterpret_cast< void* >(
                nt::scan_ida_pattern( "48 C1 E9 ? 81 E1 ? ? ? ? 48 B8 ? ? ? ? ? ? ? ? 48 03 C1 C3" )
                );

            if ( !fn_address )
                return nullptr;
        }

        using function_t = void* ( * )( std::uint64_t address );
        return reinterpret_cast< function_t >( fn_address )( address );
    }

    void* mm_get_virtual_for_physical( std::uintptr_t phys_addr ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "MmGetVirtualForPhysical" ) );
            if ( !fn_address ) return nullptr;
        }

        using function_t = void* ( * )( std::uintptr_t physical_address );
        return reinterpret_cast< function_t >( fn_address )( phys_addr );
    }

    void mm_free_non_cached_memory( void* base_address, std::size_t size ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "MmFreeNonCachedMemory" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( void*, std::size_t );
        reinterpret_cast< function_t* >( fn_address )( base_address, size );
    }

    void* mm_allocate_contiguous_memory( std::size_t size, physical_address_t highest_acceptable_address ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "MmAllocateContiguousMemory" ) );
            if ( !fn_address ) return {};
        }

        using function_t = void* ( std::size_t, physical_address_t );
        return reinterpret_cast< function_t* >( fn_address )( size, highest_acceptable_address );
    }

    void* mm_allocate_non_cached_memory( std::size_t size ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "MmAllocateNonCachedMemory" ) );
            if ( !fn_address ) return nullptr;
        }

        using function_t = void* ( std::size_t );
        return reinterpret_cast< function_t* >( fn_address )( size );
    }

    nt_status_t mm_copy_memory(
        void* target_address,
        mm_copy_address_t source_address,
        std::size_t number_of_bytes,
        std::uint32_t flags,
        std::size_t* number_of_bytes_transferred
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "MmCopyMemory" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t(
            void* target_address,
            mm_copy_address_t source_address,
            std::size_t number_of_bytes,
            std::uint32_t flags,
            std::size_t* number_of_bytes_transferred
        );

        return reinterpret_cast< function_t* >( fn_address )(
            target_address,
            source_address,
            number_of_bytes,
            flags,
            number_of_bytes_transferred
            );
    }

    void* mm_get_system_address_for_mdl_safe( void* mdl, std::uint32_t priority ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "MmGetSystemAddressForMdlSafe" ) );
            if ( !fn_address ) return {};
        }
        using function_t = void* ( * )( void* mdl, std::uint32_t priority );
        return reinterpret_cast< function_t >( fn_address )( mdl, priority );
    }

    void iof_complete_request( iop_irp_t* irp, char priority_boost ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "IofCompleteRequest" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( * )( iop_irp_t* irp, char priority_boost );
        reinterpret_cast< function_t >( fn_address )( irp, priority_boost );
    }

    std::uint32_t ps_get_process_id( eprocess_t* process ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "PsGetProcessId" ) );
            if ( !fn_address ) return {};
        }

        using function_t = std::uint32_t( eprocess_t* process );
        return reinterpret_cast< function_t* >( fn_address )( process );
    }

    bool mm_is_address_valid( void* virtual_address ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "MmIsAddressValid" ) );
            if ( !fn_address ) return {};
        }

        using function_t = bool( void* virtual_address );
        return reinterpret_cast< function_t* >( fn_address )( virtual_address );
    }

    list_entry_t* ps_active_process_head( ) {
        static list_entry_t* ps_active_process_head = nullptr;
        if ( !ps_active_process_head ) {
            static std::uint8_t* fn_address;
            if ( !fn_address ) {
                fn_address = reinterpret_cast< std::uint8_t* >(
                    get_export( oxorany( "KeCapturePersistentThreadState" ) )
                    );
                if ( !fn_address ) return {};
            }

            while ( fn_address[ 0x0 ] != 0x20
                || fn_address[ 0x1 ] != 0x48
                || fn_address[ 0x2 ] != 0x8d )
                fn_address++;

            ps_active_process_head = *reinterpret_cast< list_entry_t** >
                ( &fn_address[ 0x8 ] + *reinterpret_cast< std::int32_t* >( &fn_address[ 0x4 ] ) );
        }

        return ps_active_process_head;
    }

    std::uintptr_t ps_initial_system_process( ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "PsInitialSystemProcess" ) );
            if ( !fn_address ) return {};
        }

        return *reinterpret_cast< std::uintptr_t* >( fn_address );
    }

    iop_irp_stack_profiler_t* io_get_current_irp_stack_location( iop_irp_t* irp ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "IoGetCurrentIrpStackLocation" ) );
            if ( !fn_address ) return {};
        }

        using function_t = iop_irp_stack_profiler_t * ( * )( iop_irp_t* irp );
        return reinterpret_cast< function_t >( fn_address )( irp );
    }

    nt_status_t io_create_driver( unicode_string_t* driver_name, pdriver_initialize init ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "IoCreateDriver" ) );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( * )(
            unicode_string_t* driver_name,
            pdriver_initialize init );

        return reinterpret_cast< function_t >( fn_address )(
            driver_name,
            init
            );
    }

    nt_status_t create_thread( void* thread_handle, std::uint32_t desired_access, object_attributes_t* object_attributes, void* process_handle, pkstart_routine start_routine, void* start_context ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "PsCreateSystemThread" ) );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( * )(
            void* thread_handle,
            std::uint32_t desired_access,
            object_attributes_t* object_attributes,
            void* process_handle,
            pkstart_routine start_routine,
            void* start_context );

        return reinterpret_cast< function_t >( fn_address )(
            thread_handle,
            desired_access,
            object_attributes,
            process_handle,
            start_routine,
            start_context
            );
    }

    nt_status_t io_delete_device( device_object_t* device_object ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "IoDeleteDevice" ) );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( * )(
            device_object_t* device_object
            );

        return reinterpret_cast< function_t >( fn_address )(
            device_object
            );
    }

    nt_status_t io_delete_symbolic_link( unicode_string_t* symbolic_link_name ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "IoDeleteSymbolicLink" ) );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( * )(
            unicode_string_t* symbolic_link_name
            );

        return reinterpret_cast< function_t >( fn_address )(
            symbolic_link_name
            );
    }

    nt_status_t io_create_symbolic_link(
        unicode_string_t* symbolic_link_name,
        unicode_string_t* device_name
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "IoCreateSymbolicLink" ) );
            if ( !fn_address ) return {};
        }

        using function_t = nt_status_t( * )(
            unicode_string_t* symbolic_link_name,
            unicode_string_t* device_name
            );

        return reinterpret_cast< function_t >( fn_address )(
            symbolic_link_name,
            device_name
            );
    }

    nt_status_t io_create_device(
        driver_object_t* driver_object,
        unsigned long device_extension_size,
        unicode_string_t* device_name,
        device_type_t device_type,
        unsigned long device_characteristics,
        bool exclusive,
        device_object_t** device_object
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "IoCreateDevice" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t( * )(
            driver_object_t* driver_object,
            unsigned long device_extension_size,
            unicode_string_t* device_name,
            device_type_t device_type,
            unsigned long device_characteristics,
            bool exclusive,
            device_object_t** device_object
            );

        return reinterpret_cast< function_t >( fn_address )(
            driver_object,
            device_extension_size,
            device_name,
            device_type,
            device_characteristics,
            exclusive,
            device_object
            );
    }

    nt_status_t zw_create_file(
        void* file_handle,
        std::uint32_t desired_access,
        object_attributes_t* object_attributes,
        io_status_block_t* io_status,
        ularge_integer_t* allocation_size,
        std::uint32_t file_attributes,
        std::uint32_t share_access,
        std::uint32_t create_disposition,
        std::uint32_t create_options,
        void* ea_buffer,
        std::uint32_t ea_length
    ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ZwCreateFile" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t( * )(
            void*, std::uint32_t, object_attributes_t*, io_status_block_t*, ularge_integer_t*,
            std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, void*, std::uint32_t );
        return reinterpret_cast< function_t >( fn_address )(
            file_handle, desired_access, object_attributes, io_status, allocation_size,
            file_attributes, share_access, create_disposition, create_options, ea_buffer, ea_length );
    }

    nt_status_t zw_query_information_file(
        void* file_handle,
        io_status_block_t* io_status,
        void* file_information,
        std::uint32_t length,
        std::uint32_t file_information_class
    ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ZwQueryInformationFile" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t( * )( void*, io_status_block_t*, void*, std::uint32_t, std::uint32_t );
        return reinterpret_cast< function_t >( fn_address )( file_handle, io_status, file_information, length, file_information_class );
    }

    nt_status_t zw_read_file(
        void* file_handle,
        void* event_handle,
        void* apc_routine,
        void* apc_context,
        io_status_block_t* io_status,
        void* buffer,
        std::uint32_t length,
        LARGE_INTEGER* byte_offset,
        std::uint32_t* key
    ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ZwReadFile" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t( * )(
            void*, void*, void*, void*, io_status_block_t*, void*, std::uint32_t, LARGE_INTEGER*, std::uint32_t* );
        return reinterpret_cast< function_t >( fn_address )(
            file_handle, event_handle, apc_routine, apc_context, io_status, buffer, length, byte_offset, key );
    }

    nt_status_t zw_close( void* handle ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ZwClose" ) );
            if ( !fn_address ) return { };
        }

        using function_t = nt_status_t( * )( void* );
        return reinterpret_cast< function_t >( fn_address )( handle );
    }

    void* ex_allocate_pool_with_tag( std::uint32_t pool_type, std::size_t number_of_bytes, std::uint32_t tag ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ExAllocatePoolWithTag" ) );
            if ( !fn_address ) return { };
        }

        using function_t = void* ( * )( std::uint32_t, std::size_t, std::uint32_t );
        return reinterpret_cast< function_t >( fn_address )( pool_type, number_of_bytes, tag );
    }

    void ex_free_pool_with_tag( void* p, std::uint32_t tag ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = get_export( oxorany( "ExFreePoolWithTag" ) );
            if ( !fn_address ) return;
        }

        using function_t = void( * )( void*, std::uint32_t );
        reinterpret_cast< function_t >( fn_address )( p, tag );
    }

    std::uint32_t kprcb_context_offset( ) {
        static std::uint32_t offset = 0;
        if ( !offset ) {
            auto ke_bugcheck_ex = reinterpret_cast< std::uint8_t* >(
                get_export( oxorany( "KeBugCheckEx" ) )
                );
            if ( !ke_bugcheck_ex ) return {};

            auto scan_ptr = ke_bugcheck_ex;
            while ( scan_ptr < ke_bugcheck_ex + 0x100 ) {
                if ( ( scan_ptr[ 0 ] == 0x48 || scan_ptr[ 0 ] == 0x49 ) && scan_ptr[ 1 ] == 0x8B ) {
                    if ( scan_ptr[ 7 ] == 0xE8 ) {
                        offset = *reinterpret_cast< std::uint32_t* >( scan_ptr + 3 );
                        break;
                    }
                }
                scan_ptr++;
            }
        }

        return offset;
    }

    std::uint32_t kprcb_ipi_frozen_offset( ) {
        static std::uint32_t offset = 0;
        if ( !offset ) {
            auto ke_bugcheck_ex = reinterpret_cast< std::uint8_t* >(
                get_export( oxorany( "KeBugCheckEx" ) )
                );
            if ( !ke_bugcheck_ex ) return {};

            // Find KeBugCheck2
            auto scan_ptr = ke_bugcheck_ex;
            std::uint8_t* ke_bugcheck2 = nullptr;

            while ( scan_ptr < ke_bugcheck_ex + 0x200 ) {
                if ( scan_ptr[ 0 ] == 0xE8 ) {
                    auto target = reinterpret_cast< std::uint64_t >( scan_ptr + 5 + *reinterpret_cast< std::int32_t* >( scan_ptr + 1 ) );
                    if ( ( target & 0x3 ) == 0 ) {
                        ke_bugcheck2 = reinterpret_cast< std::uint8_t* >( target );
                        break;
                    }
                }
                scan_ptr++;
            }

            if ( !ke_bugcheck2 ) return {};

            // Find spinloop
            scan_ptr = ke_bugcheck2;
            std::uint8_t* spinloop_begin = nullptr;

            while ( scan_ptr < ke_bugcheck2 + 0x1000 ) {
                if ( !memcmp( scan_ptr, "\xF3\x90\xEB", 3 ) ) {
                    spinloop_begin = scan_ptr + 4 + *reinterpret_cast< char* >( scan_ptr + 3 );
                    break;
                }
                scan_ptr++;
            }

            if ( !spinloop_begin ) return {};

            if ( spinloop_begin[ 0 ] == 0x33 && spinloop_begin[ 4 ] == 0xE8 ) {
                auto pt = spinloop_begin + 9 + *reinterpret_cast< std::int32_t* >( spinloop_begin + 5 );
                while ( pt[ 0 ] != 0x83 || pt[ 2 ] != 0x05 )
                    pt++;

                offset = *reinterpret_cast< std::int32_t* >( pt - 4 );
            }
            else if ( spinloop_begin[ 0 ] == 0x65 && spinloop_begin[ 9 ] == 0x8B ) {
                offset = *reinterpret_cast< std::int32_t* >( spinloop_begin + 0xB );
            }
        }

        return offset;
    }

    std::uint32_t kpcr_debugger_saved_irql_offset( ) {
        static std::uint32_t offset = 0;
        if ( !offset ) {
            auto ke_bugcheck_ex = reinterpret_cast< std::uint8_t* >(
                get_export( oxorany( "KeBugCheckEx" ) )
                );
            if ( !ke_bugcheck_ex ) return {};

            auto scan_ptr = ke_bugcheck_ex;
            while ( scan_ptr < ke_bugcheck_ex + 0x200 ) {
                if ( !memcmp( scan_ptr, "\x65\x88\x04", 3 ) ) {
                    offset = *reinterpret_cast< std::uint32_t* >( scan_ptr + 4 );
                    break;
                }
                scan_ptr++;
            }
        }

        return offset;
    }

    volatile std::int32_t* ki_hardware_trigger( ) {
        static volatile std::int32_t* ptr = nullptr;
        if ( !ptr ) {
            auto ke_bugcheck_ex = reinterpret_cast< std::uint8_t* >(
                get_export( oxorany( "KeBugCheckEx" ) )
                );
            if ( !ke_bugcheck_ex ) return {};

            auto scan_ptr = ke_bugcheck_ex;
            while ( scan_ptr < ke_bugcheck_ex + 0x200 ) {
                if ( !memcmp( scan_ptr, "\xF0\xFF\x05", 3 ) ) {
                    ptr = reinterpret_cast< volatile std::int32_t* >(
                        scan_ptr + 7 + *reinterpret_cast< std::int32_t* >( scan_ptr + 3 )
                        );
                    break;
                }
                scan_ptr++;
            }
        }

        return ptr;
    }

    volatile long* ki_freeze_execution_lock( ) {
        static volatile long* ptr = nullptr;
        if ( !ptr ) {
            auto ke_bugcheck_ex = reinterpret_cast< std::uint8_t* >(
                get_export( oxorany( "KeBugCheckEx" ) )
                );
            if ( !ke_bugcheck_ex ) return {};

            // Find KeBugCheck2
            auto scan_ptr = ke_bugcheck_ex;
            std::uint8_t* ke_bugcheck2 = nullptr;

            while ( scan_ptr < ke_bugcheck_ex + 0x200 ) {
                if ( scan_ptr[ 0 ] == 0xE8 ) {
                    auto target = reinterpret_cast< std::uint64_t >( scan_ptr + 5 + *reinterpret_cast< std::int32_t* >( scan_ptr + 1 ) );
                    if ( ( target & 0x3 ) == 0 ) {
                        ke_bugcheck2 = reinterpret_cast< std::uint8_t* >( target );
                        break;
                    }
                }
                scan_ptr++;
            }

            if ( !ke_bugcheck2 ) return {};

            // Find spinloop
            scan_ptr = ke_bugcheck2;
            std::uint8_t* spinloop_begin = nullptr;

            while ( scan_ptr < ke_bugcheck2 + 0x1000 ) {
                if ( !memcmp( scan_ptr, "\xF3\x90\xEB", 3 ) ) {
                    spinloop_begin = scan_ptr + 4 + *reinterpret_cast< char* >( scan_ptr + 3 );
                    break;
                }
                scan_ptr++;
            }

            if ( !spinloop_begin ) return {};

            std::uint8_t* pt = nullptr;

            if ( spinloop_begin[ 0 ] == 0x33 && spinloop_begin[ 4 ] == 0xE8 ) {
                pt = spinloop_begin + 9 + *reinterpret_cast< std::int32_t* >( spinloop_begin + 5 );

                while ( pt[ 0 ] != 0x83 || pt[ 2 ] != 0x05 )
                    pt++;

                while ( pt[ 0 ] != 0xE8 || pt[ 4 ] != 0x00 )
                    pt++;

                pt = pt + 5 + *reinterpret_cast< std::int32_t* >( pt + 1 );
            }
            else if ( spinloop_begin[ 0 ] == 0x65 && spinloop_begin[ 0x18 ] == 0xE8 ) {
                pt = spinloop_begin + 0x1D + *reinterpret_cast< std::int32_t* >( spinloop_begin + 0x19 );
            }

            if ( !pt ) return {};

            while ( pt ) {
                if ( *reinterpret_cast< std::uint16_t* >( pt ) == 0x394C ) {
                    ptr = reinterpret_cast< volatile long* >(
                        pt + 7 + *reinterpret_cast< long* >( pt + 3 )
                        );
                    break;
                }
                else if ( *reinterpret_cast< std::uint16_t* >( pt ) == 0x8348 ) {
                    ptr = reinterpret_cast< volatile long* >(
                        pt + 8 + *reinterpret_cast< long* >( pt + 3 )
                        );
                    break;
                }
                pt++;
            }
        }

        return ptr;
    }

    volatile std::uint32_t* ki_bugcheck_active( ) {
        static volatile std::uint32_t* ptr = nullptr;
        if ( !ptr ) {
            auto ke_bugcheck_ex = reinterpret_cast< std::uint8_t* >(
                get_export( oxorany( "KeBugCheckEx" ) )
                );
            if ( !ke_bugcheck_ex ) return {};

            // Find KeBugCheck2
            auto scan_ptr = ke_bugcheck_ex;
            std::uint8_t* ke_bugcheck2 = nullptr;

            while ( scan_ptr < ke_bugcheck_ex + 0x200 ) {
                if ( scan_ptr[ 0 ] == 0xE8 ) {
                    auto target = reinterpret_cast< std::uint64_t >( scan_ptr + 5 + *reinterpret_cast< std::int32_t* >( scan_ptr + 1 ) );
                    if ( ( target & 0x3 ) == 0 ) {
                        ke_bugcheck2 = reinterpret_cast< std::uint8_t* >( target );
                        break;
                    }
                }
                scan_ptr++;
            }

            if ( !ke_bugcheck2 ) return {};

            scan_ptr = ke_bugcheck2;
            while ( scan_ptr < ke_bugcheck2 + 0x500 ) {
                if ( !memcmp( scan_ptr, "\xF0\x0F\xB1", 3 ) ) {
                    ptr = reinterpret_cast< volatile std::uint32_t* >(
                        scan_ptr + 8 + *reinterpret_cast< std::int32_t* >( scan_ptr + 4 )
                        );
                    break;
                }
                scan_ptr++;
            }
        }

        return ptr;
    }

    context_t* get_processor_context( kprcb_t* prcb = nullptr ) {
        if ( !prcb )
            prcb = reinterpret_cast< kprcb_t* >( __readgsqword( 0x20 ) );

        auto offset = kprcb_context_offset( );
        if ( !offset )
            return nullptr;

        return *reinterpret_cast< context_t** >( reinterpret_cast< std::uint8_t* >( prcb ) + offset );
    }

    kspecial_registers_t* get_processor_state( kprcb_t* prcb = nullptr ) {
        if ( !prcb )
            prcb = reinterpret_cast< kprcb_t* >( __readgsqword( 0x20 ) );

        return reinterpret_cast< kspecial_registers_t* >(
            reinterpret_cast< std::uint8_t* >( prcb ) + 0x40
            );
    }

    std::uint32_t get_processor_index( kprcb_t* prcb = nullptr ) {
        if ( !prcb )
            prcb = reinterpret_cast< kprcb_t* >( __readgsqword( 0x20 ) );

        return *reinterpret_cast< std::uint32_t* >(
            reinterpret_cast< std::uint8_t* >( prcb ) + 0x24
            );
    }

    std::uint32_t& processor_ipi_frozen( kprcb_t* prcb = nullptr ) {
        if ( !prcb )
            prcb = reinterpret_cast< kprcb_t* >( __readgsqword( 0x20 ) );

        auto offset = kprcb_ipi_frozen_offset( );
        return *reinterpret_cast< std::uint32_t* >(
            reinterpret_cast< std::uint8_t* >( prcb ) + offset
            );
    }

    std::uint8_t& processor_debugger_saved_irql( kpcr_t* pcr = nullptr ) {
        if ( !pcr )
            pcr = reinterpret_cast< kpcr_t* >( __readgsqword( 0 ) );

        auto offset = kpcr_debugger_saved_irql_offset( );
        return *reinterpret_cast< std::uint8_t* >(
            reinterpret_cast< std::uint8_t* >( pcr ) + offset
            );
    }

    nt_status_t ksep_resolve_applicable_shims_for_driver( void* shim_list, std::uint32_t shim_count ) {
        static std::uint64_t fn_address = 0ull;
        if ( !fn_address ) {
            std::uint64_t page_section_base, page_section_size;
            if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
                return static_cast< nt_status_t >( -1 );

            fn_address = nt::find_ida_pattern( page_section_base, page_section_size,
                oxorany( "48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 83 EC ? 65 48 8B 04 25 ? ? ? ? 33 F6" ) );
            if ( !fn_address )
                return static_cast< nt_status_t >( -1 );
        }

        using function_t = nt_status_t( __fastcall* )( void*, std::uint32_t );
        return reinterpret_cast< function_t >( fn_address )( shim_list, shim_count );
    }

    nt_status_t zw_trace_control(
        std::uint32_t function_code,
        void* in_buffer,
        std::uint32_t in_buffer_len,
        void* out_buffer,
        std::uint32_t out_buffer_len,
        std::uint32_t* return_length
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "ZwTraceControl" ) );
            if ( !fn_address ) return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( * )(
            std::uint32_t,
            void*,
            std::uint32_t,
            void*,
            std::uint32_t,
            std::uint32_t*
            );

        return reinterpret_cast<function_t>( fn_address )(
            function_code,
            in_buffer,
            in_buffer_len,
            out_buffer,
            out_buffer_len,
            return_length
            );
    }

    nt_status_t zw_set_system_information(
        system_information_class_t system_information_class,
        void* system_information,
        std::uint32_t system_information_length
    ) {
        static auto fn_address = 0ull;
        if ( !fn_address ) {
            fn_address = nt::get_export( oxorany( "ZwSetSystemInformation" ) );
            if ( !fn_address ) return nt_status_t::unsuccessful;
        }

        using function_t = nt_status_t( * )(
            system_information_class_t,
            void*,
            std::uint32_t
            );

        return reinterpret_cast<function_t>( fn_address )(
            system_information_class,
            system_information,
            system_information_length
            );
    }
}