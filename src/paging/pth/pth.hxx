#pragma once

namespace paging {
	namespace pth {
		struct hook_state_t {
			std::uint8_t original_bytes[ 64 ]{ };
			std::size_t hook_size{ };
			std::uint64_t trampoline{ };
		};

		constexpr std::uint8_t detour_shellcode[] = {
			0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x50,
			0xC3
		};

		constexpr std::size_t detour_size = sizeof( detour_shellcode );

		std::size_t calculate_hook_size( std::uint64_t target_pa, std::size_t min_size = detour_size ) {
			std::uint8_t buffer[ 64 ];
			if ( !dpm::read_physical( target_pa, buffer, sizeof( buffer ) ) ) {
				return 0;
			}

			std::size_t total_len = 0;
			while ( total_len < min_size && total_len < sizeof( buffer ) ) {
				hde64s hde;
				hde64_disasm( &buffer[ total_len ], &hde );
				if ( hde.len == 0 )
					break;
				total_len += hde.len;
			}

			return total_len;
		}

		std::uint64_t create_trampoline( std::uint64_t target_va, const std::uint8_t* original_bytes, 
			std::size_t hook_size ) {
			
			auto trampoline = reinterpret_cast< std::uint8_t* >( mmu::alloc_page( 0x100 ) );
			if ( !trampoline ) {
				nt::dbg_print( oxorany( "[pth] Failed to allocate trampoline\n" ) );
				return 0;
			}

			if ( !nt::mm_set_page_protection( reinterpret_cast< std::uint64_t >( trampoline ), 
				0x100, 0x40 ) ) {
				nt::dbg_print( oxorany( "[pth] Failed to set trampoline protection\n" ) );
				mmu::free_page( reinterpret_cast< std::uint64_t >( trampoline ), 0x100 );
				return 0;
			}

			if ( !hide_pages( trampoline, 0x100 ) ) {
				nt::dbg_print( oxorany( "[pth] Failed to hide trampoline pages\n" ) );
				mmu::free_page( reinterpret_cast< std::uint64_t >( trampoline ), 0x100 );
				return 0;
			}

			std::memcpy( trampoline, original_bytes, hook_size );

			std::uint64_t jmp_back = target_va + hook_size;
			std::uint8_t jmp_back_code[ detour_size ];
			std::memcpy( jmp_back_code, detour_shellcode, detour_size );
			std::memcpy( &jmp_back_code[ 2 ], &jmp_back, sizeof( std::uint64_t ) );
			std::memcpy( &trampoline[ hook_size ], jmp_back_code, detour_size );

			return reinterpret_cast< std::uint64_t >( trampoline );
		}

		template < typename org_t >
		bool create( std::uint64_t target_va, void* hook_function, org_t* original_function,
			hook_state_t* out_state = nullptr ) {
			if ( !target_va || !hook_function || !original_function ) {
				nt::dbg_print( oxorany( "[pth] Invalid parameters\n" ) );
				return false;
			}

			std::uint64_t target_pa = 0;
			if ( !translate_linear( target_va, &target_pa ) ) {
				nt::dbg_print( oxorany( "[pth] Failed to translate VA 0x%llx to PA\n" ), target_va );
				return false;
			}

			nt::dbg_print( oxorany( "[pth] Target VA: 0x%llx -> PA: 0x%llx\n" ), target_va, target_pa );

			std::uint8_t buffer[ 64 ];
			if ( !dpm::read_physical( target_pa, buffer, sizeof( buffer ) ) ) {
				nt::dbg_print( oxorany( "[pth] Failed to read target bytes\n" ) );
				return false;
			}

			auto hook_size = calculate_hook_size( target_pa, detour_size );
			if ( hook_size < detour_size ) {
				nt::dbg_print( oxorany( "[pth] Hook size too small: %zu (need %zu)\n" ),
					hook_size, detour_size );
				return false;
			}

			nt::dbg_print( oxorany( "[pth] Hook size: %zu bytes\n" ), hook_size );

			auto trampoline = create_trampoline( target_va, buffer, hook_size );
			if ( !trampoline ) {
				nt::dbg_print( oxorany( "[pth] Failed to create trampoline\n" ) );
				return false;
			}

			nt::dbg_print( oxorany( "[pth] Trampoline created at: 0x%llx\n" ), trampoline );

			std::uint8_t hook_bytes[ detour_size ];
			std::memcpy( hook_bytes, detour_shellcode, detour_size );
			auto hook_addr = reinterpret_cast< std::uint64_t >( hook_function );
			std::memcpy( &hook_bytes[ 2 ], &hook_addr, sizeof( std::uint64_t ) );

			if ( !dpm::write_physical( target_pa, hook_bytes, detour_size ) ) {
				nt::dbg_print( oxorany( "[pth] Failed to write hook bytes\n" ) );
				mmu::free_page( trampoline, 0x100 );
				return false;
			}

			if ( hook_size > detour_size ) {
				std::uint8_t nops[ 32 ];
				memset( nops, 0x90, sizeof( nops ) );

				std::size_t nop_count = hook_size - detour_size;
				if ( !dpm::write_physical( target_pa + detour_size, nops, nop_count ) ) {
					nt::dbg_print( oxorany( "[pth] Warning: Failed to write NOP padding\n" ) );
				}
			}

			tlb::flush_caches( target_va );
			nt::ke_invalidate_all_caches( );

			if ( original_function ) {
				*original_function = reinterpret_cast< org_t >( trampoline );
			}

			if ( out_state ) {
				std::memcpy( out_state->original_bytes, buffer, hook_size );
				out_state->hook_size = hook_size;
				out_state->trampoline = trampoline;
			}

			nt::dbg_print( oxorany( "[pth] Hook successfully installed at VA: 0x%llx (PA: 0x%llx)\n" ),
				target_va, target_pa );
			return true;
		}

		bool is_detour_pattern( const std::uint8_t* bytes, std::size_t size ) {
			if ( size < detour_size ) {
				return false;
			}

			if ( bytes[ 0 ] == 0x48 && bytes[ 1 ] == 0xB8 &&
				bytes[ 10 ] == 0x50 && bytes[ 11 ] == 0xC3 ) {
				return true;
			}

			return false;
		}

		bool is_hooked( std::uint64_t target_va, const hook_state_t* known_state ) {
			if ( !target_va || !known_state || !known_state->hook_size ) {
				return false;
			}

			std::uint64_t target_pa = 0;
			if ( !translate_linear( target_va, &target_pa ) ) {
				return false;
			}

			std::uint8_t current_bytes[ 64 ];
			if ( !dpm::read_physical( target_pa, current_bytes, sizeof( current_bytes ) ) ) {
				return false;
			}

			return !memcmp( current_bytes, known_state->original_bytes, known_state->hook_size );
		}

		bool remove( std::uint64_t target_va, hook_state_t& state ) {
			if ( !target_va || !state.hook_size ) {
				nt::dbg_print( oxorany( "[pth] Invalid parameters for remove\n" ) );
				return false;
			}

			std::uint64_t target_pa = 0;
			if ( !translate_linear( target_va, &target_pa ) ) {
				nt::dbg_print( oxorany( "[pth] Failed to translate VA for removal\n" ) );
				return false;
			}

			if ( !dpm::write_physical( target_pa, state.original_bytes, state.hook_size ) ) {
				nt::dbg_print( oxorany( "[pth] Failed to restore original bytes\n" ) );
				return false;
			}

			if ( state.trampoline ) {
				std::uint8_t bytes = 0;
				std::memcpy( reinterpret_cast< void* >( state.trampoline ), &bytes, state.hook_size );
			}

			tlb::flush_caches( target_va );
			nt::ke_invalidate_all_caches( );

			nt::dbg_print( oxorany( "[pth] Hook removed from VA: 0x%llx\n" ), target_va );
			return true;
		}
	}
}
