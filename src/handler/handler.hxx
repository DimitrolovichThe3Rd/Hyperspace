#pragma once

namespace handler {
	using namespace client;
	void* m_wnf_subscription{ };
	void* m_wnf_rundown{ };
	void* m_wnf_ctx{ };

	bool create_rundown( ) {
		nt::ex_initialize_rundown_protection( &m_wnf_rundown );
		m_wnf_ctx = nt::ex_allocate_pool_with_tag( 64, sizeof( std::uint32_t ), oxorany( 'Wnfx' ) );
		if ( !m_wnf_ctx )
			return false;

		memset( m_wnf_ctx, 0, sizeof( std::uint32_t ) );
		return true;
	}

	nt_status_t subscribe_callback( ) {
		if ( !client::is_attached( ) ) {
			return nt_status_t::success;
		}

		auto result = nt::ke_wait_for_single_object(
			m_request_handle,
			0,
			0,
			false,
			0
		);

		if ( result == nt_status_t::timeout ) {
			return nt_status_t::success;
		}

		m_data_request->m_status = true;
		switch ( m_data_request->m_request_type ) {
		case control::data_type::ping: { } break;
		case control::data_type::update_root: {
			m_data_request->m_message_count = client::update_root_logger( );
		} break;
		case control::data_type::get_eprocess: {
			m_data_request->m_process = process::get_eprocess( m_data_request->m_process_id );
		} break;
		case control::data_type::get_process_peb: {
			m_data_request->m_process_peb = process::get_process_peb( m_data_request->m_process );
		} break;
		case control::data_type::get_base_address: {
			m_data_request->m_address2 = process::get_section_base_address( m_data_request->m_process );
		} break;
		case control::data_type::get_process_cr3: {
			auto process = m_data_request->m_process;
			auto section_base = reinterpret_cast< std::uint64_t >(
				process::get_section_base_address( process )
				);

			m_data_request->m_status = nt::get_os_version( ) >= 26200
				? paging::get_process_cr3( section_base, &m_data_request->m_address1 )
				: hal::get_process_cr3( process, &m_data_request->m_address1 );
		} break;
		case control::data_type::fire_nmi: {
			m_data_request->m_status = false;

			//nt::ke_initialize_event( &hal::stack::m_event, 1, false );
			//hal::stack::m_target_process = m_data_request->m_process;
			//hal::stack::m_context->m_address = m_data_request->m_address;
			//hal::stack::m_target_callback = [ ]( ) {
			//	nmi::execute_nmi( 
			//		hal::stack::m_target_process,
			//		hal::stack::m_context->m_address
			//	);
			//	};

			//if ( hal::stack::install_hook( ) ) {
			//	auto result = nt::ke_wait_for_single_object(
			//		&hal::stack::m_event,
			//		0,
			//		0,
			//		false,
			//		10000
			//	);

			//	if ( result == nt_status_t::timeout )
			//		nt::dbg_print( oxorany( "[fire_nmi] Timeout waiting for NMI\n" ) );

			//	hal::stack::unhook( );
			//	hal::stack::m_target_callback = nullptr;
			//	m_data_request->m_status = !result;
			//}

			//nt::ke_clear_event( &hal::stack::m_event );
		} break;
		case control::data_type::swap_context: {
			paging::attach_to_process(
				m_data_request->m_address,
				&m_data_request->m_address1
			);
		} break;
		case control::data_type::hyperspace_create: {
			m_data_request->m_status =
				paging::hyperspace::create_hyperspace(
					m_data_request->m_process
				);
		} break;
		case control::data_type::hyperspace_allocate: {
			m_data_request->m_address =
				paging::hyperspace::allocate_in_hyperspace(
					m_data_request->m_process,
					m_data_request->m_size,
					m_data_request->m_high_address
				);
		} break;
		case control::data_type::threads_to_hyperspace: {
			m_data_request->m_status =
				paging::hyperspace::switch_to_hyperspace(
					m_data_request->m_thread_id,
					m_data_request->m_process
				);
		} break;
		case control::data_type::threads_from_hyperspace: {
			m_data_request->m_status =
				paging::hyperspace::switch_from_hyperspace(
					m_data_request->m_thread_id,
					m_data_request->m_process
				);
		} break;
		case control::data_type::eac_ping: {
			m_data_request->m_status = eac::is_active( );
		} break;
		case control::data_type::eac_attach_process: {
			m_data_request->m_status = eac::memory::attach_process(
				m_data_request->m_process,
				&m_data_request->m_apc_state
			);
		} break;
		case control::data_type::eac_detach_process: {
			eac::memory::detach_process(
				m_data_request->m_process,
				&m_data_request->m_apc_state
			);
		} break;
		case control::data_type::eac_read_virtual: {
			m_data_request->m_status = eac::memory::read_virtual(
				m_data_request->m_process,
				m_data_request->m_address,
				m_data_request->m_address2,
				m_data_request->m_size
			);
		} break;
		case control::data_type::eac_write_virtual: {
			m_data_request->m_status = eac::memory::write_virtual(
				m_data_request->m_process,
				m_data_request->m_address,
				m_data_request->m_address2,
				m_data_request->m_size
			);
		} break;
		case control::data_type::eac_allocate_virtual: {
			m_data_request->m_address = eac::memory::allocate_virtual(
				m_data_request->m_process_id,
				m_data_request->m_size,
				m_data_request->m_protection
			);
		} break;
		case control::data_type::eac_page_memory: {
			m_data_request->m_status = eac::memory::page_memory(
				m_data_request->m_process_id,
				reinterpret_cast< void* >( m_data_request->m_address ),
				m_data_request->m_size
			);
		} break;
		case control::data_type::eac_protect_virtual: {
			m_data_request->m_status = eac::memory::protect_virtual(
				m_data_request->m_process,
				&m_data_request->m_address,
				&m_data_request->m_size,
				m_data_request->m_protection,
				&m_data_request->m_old_protection
			);
		} break;
		case control::data_type::eac_free_virtual: {
			m_data_request->m_status = eac::memory::free_virtual(
				m_data_request->m_process_id,
				m_data_request->m_address,
				m_data_request->m_size
			);
		} break;
		case control::data_type::vad_allocate_virtual: {
			m_data_request->m_address = vad::allocate_virtual(
				m_data_request->m_process,
				m_data_request->m_size,
				mmu::protection_style::readwrite
			);
		} break;
		case control::data_type::remap_allocate_virtual: {
			m_data_request->m_status = paging::hyperspace::create_hyperspace(
				m_data_request->m_process );
			if ( m_data_request->m_status ) {
				auto base_address = paging::hyperspace::allocate_in_hyperspace(
					m_data_request->m_process,
					m_data_request->m_size
				);

				if ( base_address ) {
					std::uint64_t old_cr3;
					paging::attach_to_process(
						process::get_directory_table_base( paging::hyperspace::m_entries
							[ paging::hyperspace::find_entry( m_data_request->m_process ) ].m_clone_process ),
						&old_cr3 );

					m_data_request->m_address1 = paging::remap_physical_page(
						m_data_request->m_address,
						base_address
					);

					paging::attach_to_process( m_data_request->m_address );

					if ( !m_data_request->m_address1 )
						break;

					_virt_addr_t va{ m_data_request->m_address1 };
					nt::dbg_print( oxorany( "[remap] pml4e index: %i\n" ), va.pml4e_index );
					nt::dbg_print( oxorany( "[remap] pdpte index: %i\n" ), va.pdpte_index );
					nt::dbg_print( oxorany( "[remap] pde index: %i\n" ), va.pde_index );
					nt::dbg_print( oxorany( "[remap] pte index: %i\n" ), va.pte_index );

					::pml4e pml4e;
					paging::dpm::read_physical(
						paging::m_target_cr3 + ( va.pml4e_index * sizeof( pml4e ) ),
						&pml4e, sizeof( pml4e ) );

					nt::dbg_print( oxorany( "[remap] pml4e: %d %llx \n" ), pml4e.hard.present, pml4e.hard.pfn );

					::pdpte pdpte;
					paging::dpm::read_physical(
						( pml4e.hard.pfn << paging::page_shift ) + ( va.pdpte_index * sizeof( pdpte ) ),
						&pdpte, sizeof( pdpte ) );

					nt::dbg_print( oxorany( "[remap] pdpte: %d %llx \n" ), pdpte.hard.present, pdpte.hard.pfn );

					::pde pde;
					paging::dpm::read_physical(
						( pdpte.hard.pfn << paging::page_shift ) + ( va.pde_index * sizeof( pde ) ),
						&pde, sizeof( pde ) );

					nt::dbg_print( oxorany( "[remap] pde: %d %llx \n" ), pde.hard.present, pde.hard.pfn );

					::pte pte;
					paging::dpm::read_physical(
						( pde.hard.pfn << paging::page_shift ) + ( va.pte_index * sizeof( pte ) ),
						&pte, sizeof( pte ) );

					nt::dbg_print( oxorany( "[remap] pte: %d %llx \n" ), pte.hard.present, pte.hard.pfn );
				}
			}
		} break;
		case control::data_type::create_instrumentation_return: {
			m_data_request->m_status = ssdt::hook_instrumentation(
				m_data_request->m_process,
				m_data_request->m_address
			);
		} break;
		case control::data_type::set_page_protection: {
			m_data_request->m_status = paging::change_page_protection(
				m_data_request->m_address,
				m_data_request->m_page_protection,
				m_data_request->m_user_supervisor );
		} break;
		case control::data_type::hyperspace_entries: {
			m_data_request->m_status = paging::hyperspace_entries(
				m_data_request->m_pt_entries,
				m_data_request->m_address );
		} break;
		case control::data_type::translate_linear: {
			m_data_request->m_status = paging::translate_linear(
				m_data_request->m_address,
				&m_data_request->m_address1 );
		} break;
		case control::data_type::map_process_page: {
			m_data_request->m_address2 = paging::ptm::map_page(
				m_data_request->m_address,
				m_data_request->m_page_protection,
				m_data_request->m_user_supervisor );
		} break;
		case control::data_type::read_physical: {
			m_data_request->m_status = paging::dpm::read_physical(
				m_data_request->m_address,
				m_data_request->m_address2,
				m_data_request->m_size );
		} break;
		case control::data_type::write_physical: {
			m_data_request->m_status = paging::dpm::write_physical(
				m_data_request->m_address,
				m_data_request->m_address2,
				m_data_request->m_size );
		} break;
		case control::data_type::attach_process: {
			m_data_request->m_status = process::attach(
				m_data_request->m_process,
				&m_data_request->m_old_process );
		} break;
		case control::data_type::detach_process: {
			m_data_request->m_status = process::attach( m_data_request->m_old_process );
		} break;
		case control::data_type::unload_driver: {
			client::detach( );
		} break;
		case control::data_type::unload_hook: {
			client::detach( );
			callback::remove_image( );
			callback::remove_process( );
		} break;
		default: {
			m_data_request->m_status = false;
		} break;
		}

		if ( m_response_handle ) {
			nt::ke_release_semaphore( m_response_handle, 0, 1, false );
		}

		return nt_status_t::success;
	}

	void process_callback( HANDLE parent_id, HANDLE process_id, bool create ) {
		if ( create ) {
			auto current_process = reinterpret_cast< std::uint64_t >(
				nt::ps_lookup_process_by_pid( reinterpret_cast< std::uint32_t >( process_id ) )
				);
			if ( !current_process )
				return;

			char image_file_name[ 15 ];
			auto image_file_name_offset = nt::get_image_file_name_offset( );
			std::memcpy(
				&image_file_name,
				reinterpret_cast< void* >( current_process + image_file_name_offset ),
				sizeof( image_file_name )
			);

			if ( !std::strcmp( image_file_name, oxorany( "hyperspace.exe" ) ) ) {
				if ( !client::setup( reinterpret_cast< std::uint32_t >( parent_id ) ) ) {
					nt::dbg_print( oxorany( "[process] process_callback: Could not connect to process\n" ) );
					client::detach( );
				}
			}

			if ( !std::strcmp( image_file_name, oxorany( "EasyAntiCheat_" ) ) ) {
				if ( !eac::hooks::register_hooks( ) ) {
					nt::dbg_print( oxorany( "[process] process_callback: Could not register hooks\n" ) );
				}
			}
		}
	}

	void image_callback( unicode_string_t* image_name, HANDLE process_id, image_info_t* image_info ) {
		auto file_name = wcsrchr( image_name->m_buffer, oxorany( L'\\' ) );
		if ( file_name )
			file_name++;
		else
			file_name = image_name->m_buffer;

		if ( !wcscmp( file_name, oxorany( L"EasyAntiCheat_EOS.sys" ) ) ) {
			eac::m_module_base = reinterpret_cast< std::uint64_t >( image_info->m_image_base );
			eac::m_module_size = image_info->m_image_size;
			if ( !eac::m_module_base || !eac::m_module_size ) {
				nt::dbg_print( oxorany( "[KEP] Could not get EAC module.\n" ) );
				client::root::push( oxorany( "[KEP] Could not get EAC module." ) );
				return;
			}

			eac::initialize( image_info );
			eac::hooks::unregister( nullptr );
		}
	}
}