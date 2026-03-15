#pragma once

namespace instrum {
    kevent_t m_event;
    eprocess_t* m_target_process;
    std::uint64_t m_shellcode_address;
    paging::pth::hook_state_t m_hook_state{};

    kthread_t* ( __fastcall* ki_setup_for_instrumentation_return_org )( ktrap_frame_t* ) = nullptr;
    kthread_t* __fastcall ki_setup_for_instrumentation_return_hk( ktrap_frame_t* trap_frame ) {
        auto current_thread = ki_setup_for_instrumentation_return_org( trap_frame );

        auto thread_to_process_offset = nt::get_thread_to_process_offset( );
        auto current_process = *reinterpret_cast< eprocess_t** >(
            current_thread + thread_to_process_offset
            );
        if ( current_process != m_target_process )
            return current_thread;

        if ( trap_frame->m_seg_cs != 0x33 )
            return current_thread;

        if ( m_shellcode_address ) {
            trap_frame->m_rip = m_shellcode_address;
            trap_frame->m_eflags |= 0x200;
        }

        nt::ke_set_event( &m_event, 0, false );
        return current_thread;
    }

    bool create_hook( ) {
        nt::ke_initialize_event( &m_event, 1, false );

        auto ki_setup_for_instrumentation_return = nt::scan_ida_pattern(
            oxorany( "65 48 8B 04 25 ? ? ? ? 48 8B 90 ? ? ? ? 4C 8B 82 ? ? ? ? 4D 85 C0 0F 85" )
        );
        if ( !ki_setup_for_instrumentation_return )
            return false;

        client::root::push( oxorany( "[instrum] KiSetupForInstrumentationReturn: %llx" ), ki_setup_for_instrumentation_return );

        return paging::pth::create(
            ki_setup_for_instrumentation_return,
            ki_setup_for_instrumentation_return_hk,
            &ki_setup_for_instrumentation_return_org
        );
    }

    void unhook( ) {
        auto ki_setup_for_instrumentation_return = nt::scan_ida_pattern(
            oxorany( "65 48 8B 04 25 ? ? ? ? 48 8B 90 ? ? ? ? 4C 8B 82 ? ? ? ? 4D 85 C0 0F 85" )
        );
        if ( !ki_setup_for_instrumentation_return )
            return;

        m_shellcode_address = 0;
        m_target_process = nullptr;
        nt::ke_clear_event( &m_event );
        paging::pth::remove( ki_setup_for_instrumentation_return, m_hook_state );
    }
}