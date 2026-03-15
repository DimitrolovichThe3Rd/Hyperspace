#pragma once

namespace ssdt {
	kevent_t m_event;
	bool ( *m_target_callback )( void* ) = nullptr;
	void* m_target_context = nullptr;

	struct system_call_entry_t {
		eprocess_t* m_target_process;
		std::uint64_t m_target_address;
		void* m_thread_handle{ };
		client_id_t m_client_id{ };
	};

	paging::pth::hook_state_t m_entry_state{ };
	std::uint64_t( *ki_track_system_call_entry_org )( std::uint64_t, std::uint64_t, int, std::uint64_t ) = nullptr;
	std::uint64_t ki_track_system_call_entry_hk(
		std::uint64_t syscall_handler,
		std::uint64_t syscall_data,
		int index,
		std::uint64_t trap_frame
	) {
		if ( m_target_callback && m_target_context ) {
			if ( m_target_callback( m_target_context ) ) {
				nt::ke_set_event( &m_event, 0, false );
			}
		}

		return 0;
	}

	paging::pth::hook_state_t m_exit_state{ };
	std::uint64_t( *ki_track_system_call_exit_org )( std::uint64_t, std::uint64_t ) = nullptr;
	std::uint64_t ki_track_system_call_exit_hk( std::uint64_t ki_system_service_trace_callback, std::uint64_t syscall_handler ) {
		return syscall_handler;
	}

	bool hook_system_call_entry( ) {
		std::uint64_t page_section_base;
		std::uint64_t page_section_size;
		if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
			return false;

		auto ki_track_system_call_entry = nt::find_ida_pattern(
			page_section_base,
			page_section_size,
			oxorany( "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 41 56 41 57 48 83 EC ? 65 48 8B 04 25 ? ? ? ? 48 8B F1" )
		);
		if ( !ki_track_system_call_entry )
			return false;

		auto ki_track_system_call_exit = nt::find_ida_pattern(
			page_section_base,
			page_section_size,
			oxorany( "4C 8B DC 49 89 53 ? 48 83 EC ? 48 85 C9" )
		);
		if ( !ki_track_system_call_exit )
			return false;

		if ( !paging::pth::create(
			ki_track_system_call_entry,
			ki_track_system_call_entry_hk,
			&ki_track_system_call_entry_org,
			&m_entry_state ) ) return false;

		if ( !paging::pth::create(
			ki_track_system_call_exit,
			ki_track_system_call_exit_hk,
			&ki_track_system_call_exit_org,
			&m_exit_state ) ) return false;

		auto ki_dynamic_trace_mask = nt::get_ki_dynamic_trace_mask_ptr( );
		if ( ki_dynamic_trace_mask )
			*ki_dynamic_trace_mask = 1;

		return true;
	}

	bool unhook_system_call_entry( ) {
		std::uint64_t page_section_base;
		std::uint64_t page_section_size;
		if ( !nt::get_section( oxorany( "PAGE" ), &page_section_base, &page_section_size ) )
			return false;

		auto ki_dynamic_trace_mask = nt::get_ki_dynamic_trace_mask_ptr( );
		if ( ki_dynamic_trace_mask )
			*ki_dynamic_trace_mask = 0;

		bool result = true;
		if ( ki_track_system_call_entry_org ) {
			auto ki_track_system_call_entry = nt::find_ida_pattern(
				page_section_base,
				page_section_size,
				oxorany( "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 41 56 41 57 48 83 EC ? 65 48 8B 04 25 ? ? ? ? 48 8B F1" )
			);
			if ( !ki_track_system_call_entry )
				return false;

			result &= paging::pth::remove(
				ki_track_system_call_entry,
				m_entry_state );
			ki_track_system_call_entry_org = nullptr;
		}

		if ( ki_track_system_call_exit_org ) {
			auto ki_track_system_call_exit = nt::find_ida_pattern(
				page_section_base,
				page_section_size,
				oxorany( "4C 8B DC 49 89 53 ? 48 83 EC ? 48 85 C9" )
			);
			if ( !ki_track_system_call_exit )
				return false;

			result &= paging::pth::remove(
				ki_track_system_call_exit,
				m_exit_state );
			ki_track_system_call_exit_org = nullptr;
		}

		return result;
	}

	bool hook_instrumentation( eprocess_t* target_process, std::uint64_t target_address ) {
		auto system_call_entry = reinterpret_cast< system_call_entry_t* >( mmu::alloc_page( sizeof( system_call_entry_t ) ) );
		if ( !system_call_entry )
			return false;

		system_call_entry->m_target_process = target_process;
		system_call_entry->m_target_address = target_address;
		nt::ke_initialize_event( &m_event, 1, false );

		m_target_context = system_call_entry;
		m_target_callback = [ ]( void* context ) -> bool {
			if ( !context ) return false;

			auto system_call_entry = reinterpret_cast < system_call_entry_t* >( context );
			if ( system_call_entry->m_target_process == nt::ps_get_current_process( ) ) {
				auto result = nt::rtl_create_user_thread(
					reinterpret_cast< void* >( -1 ),
					0, true, 0, 0, 0,
					reinterpret_cast< void* >( system_call_entry->m_target_address ),
					0, 
					&system_call_entry->m_thread_handle, 
					&system_call_entry->m_client_id
				);

				if ( result ) {
					nt::dbg_print( oxorany( "[SSDT] Could not create thread.\n" ) );
					return false;
				}

				nt::dbg_print( oxorany( "[SSDT] Created suspended thread (TID: %d)\n" ),
					system_call_entry->m_client_id.m_unique_thread );
				
				return true;
			}

			return false;
			};

		if ( !hook_system_call_entry( ) )
			return false;

		auto result = nt::ke_wait_for_single_object( &m_event, 0, 0, false, 3000 );

		unhook_system_call_entry( );
		m_target_callback = nullptr;
		m_target_context = nullptr;
		nt::ke_clear_event( &m_event );

		if ( result == nt_status_t::timeout ) {
			nt::dbg_print( oxorany( "[SSDT] Could not execute via APC\n" ) );
			return false;
		}

		nt::dbg_print( oxorany( "[SSDT] Thread could not execute\n" ) );

		//auto thread_id = reinterpret_cast< std::uint32_t >(
		//	system_call_entry->m_client_id.m_unique_thread );
		//auto user_thread = nt::ps_lookup_thread_by_tid( thread_id );
		//if ( !user_thread ) {
		//	nt::dbg_print( oxorany( "[SSDT] Could not lookup user thread.\n" ) );
		//	return false;
		//}

		//unsigned long suspend_count = 0;
		//result = nt::ps_resume_thread( user_thread, &suspend_count );
		//if ( result ) {
		//	nt::dbg_print( oxorany( "[SSDT] Could not resume user thread.\n" ) );
		//	return false;
		//}

		//nt::dbg_print( oxorany( "[SSDT] Resumed user thread.\n" ) );

		//result = nt::ke_wait_for_single_object( system_call_entry->m_thread_handle, 0, 0, false, 3000 );
		//if ( result == nt_status_t::timeout ) {
		//	nt::dbg_print( oxorany( "[SSDT] Execution timed out after 15 seconds.\n" ) );
		//	return false;
		//}

		//nt::dbg_print( oxorany( "[SSDT] Executed successfully.\n" ) );
		return !result;
	}
}