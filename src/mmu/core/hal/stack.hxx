#pragma once

namespace hal {
    paging::pth::hook_state_t m_hal_state;
    struct clear_branch_record_stack_t {
        eprocess_t* m_target_process;
        std::uint64_t m_target_cr3;
    };

    namespace stack {
        kevent_t m_event;
        bool ( *m_target_callback )( void* ) = nullptr;
        void* m_target_context = nullptr;
        constexpr auto hal_offset = 0x400;

        namespace handler {
            std::uint8_t( *hal_clear_last_branch_record_stack_original )( ) = nullptr;
            std::uint8_t __fastcall hal_clear_last_branch_record_stack( ) {
                if ( !m_target_callback || !m_target_context )
                    return hal_clear_last_branch_record_stack_original( );

                if ( m_target_callback( m_target_context ) ) {
                    nt::ke_set_event( &m_event, 0, false );
                }

                return hal_clear_last_branch_record_stack_original( );
            }
        }

        bool install_hook( ) {
            auto hal_private_dispatch = nt::get_hal_private_dispatch( );
            if ( !hal_private_dispatch ) return false;

            auto hal_clear_last_branch_record_stack = reinterpret_cast
                < std::uint64_t >( hal_private_dispatch->m_hal_clear_last_branch_record_stack );
            if ( !hal_clear_last_branch_record_stack ) return false;

            if ( !paging::pth::create(
                hal_clear_last_branch_record_stack,
                handler::hal_clear_last_branch_record_stack,
                &handler::hal_clear_last_branch_record_stack_original,
                &m_hal_state
            ) ) return false;

            auto ki_cpu_tracing_flags = nt::get_ki_cpu_tracing_flags( );
            if ( ki_cpu_tracing_flags )
                *ki_cpu_tracing_flags = 2;

            return true;
        }

        bool unhook( ) {
            if ( handler::hal_clear_last_branch_record_stack_original != nullptr ) {
                auto hal_private_dispatch = nt::get_hal_private_dispatch( );
                if ( !hal_private_dispatch ) return false;

                auto hal_clear_last_branch_record_stack = reinterpret_cast
                    < std::uint64_t >( hal_private_dispatch->m_hal_clear_last_branch_record_stack );
                if ( !hal_clear_last_branch_record_stack ) return false;

                if ( !paging::pth::remove(
                    hal_clear_last_branch_record_stack,
                    m_hal_state
                ) ) return false;
            }

            auto ki_cpu_tracing_flags = nt::get_ki_cpu_tracing_flags( );
            if ( ki_cpu_tracing_flags )
                *ki_cpu_tracing_flags = 0;

            return true;
        }
    }

    bool get_process_cr3( eprocess_t* target_process, std::uint64_t* process_cr3 ) {
        auto clear_branch_record_stack = reinterpret_cast
            < clear_branch_record_stack_t* >( mmu::alloc_page( sizeof( clear_branch_record_stack_t ) ) );
        if ( !clear_branch_record_stack )
            return false;

        clear_branch_record_stack->m_target_process = target_process;
        nt::ke_initialize_event( &stack::m_event, 1, false );

        stack::m_target_context = clear_branch_record_stack;
        stack::m_target_callback = [ ]( void* context ) -> bool {
            if ( !context ) return false;

            auto stack_context = reinterpret_cast < clear_branch_record_stack_t* >( context );
            if ( stack_context->m_target_process == nt::io_get_current_process( ) ) {
                stack_context->m_target_cr3 = current_cr3;
                return true;
            }

            return false;
            };

        if ( !stack::install_hook( ) )
            return false;

        auto result = nt::ke_wait_for_single_object( &stack::m_event, 0, 0, false, 3000 );
        if ( result == nt_status_t::timeout ) {
            nt::dbg_print( oxorany( "[get_process_cr3] Timeout waiting for CR3\n" ) );
        }

        stack::unhook( );
        stack::m_target_callback = nullptr;

        if ( process_cr3 )
            *process_cr3 = clear_branch_record_stack->m_target_cr3;

        mmu::free_page(
            reinterpret_cast< std::uint64_t >( clear_branch_record_stack ),
            sizeof( clear_branch_record_stack_t )
        );

        nt::ke_clear_event( &stack::m_event );
        return !result;
    }
}