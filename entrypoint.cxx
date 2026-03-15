#include <impl/includes.h>

int entry_point( ) {
    //FAKE_SIGNATURES;

    nt::m_module_base = nt::get_nt_base( );
    if ( !nt::m_module_base )
        return false;

    nt::m_eprocess = reinterpret_cast< eprocess_t* >( nt::ps_initial_system_process( ) );
    if ( !nt::m_eprocess )
        return false;

    phys::init_mask( );
    if ( !phys::init_ranges( ) )
        return false;

    paging::m_system_cr3 = process::get_directory_table_base( nt::m_eprocess );
    paging::attach_to_process( paging::m_system_cr3 );
    if ( !paging::dpm::initialize( ) )
        return false;

    //if ( !hal::exception::initialize( ) )
    //    return false;

    if ( !etw::trace::initialize( ) )
        return false;

    if ( !etw::register_hooks( ) )
        return false;

    //if ( !eac::hooks::register_hooks( ) )
    //    return false;

    //if ( !nmi::initialize( ) )
    //    return false;

    if ( !handler::create_rundown( ) )
        return false;

    auto subscribe_callback = [ ](
        void*, PCWNF_STATE_NAME, long, long, void*, void*
        ) -> nt_status_t {
            if ( !nt::ex_acquire_rundown_protection( &handler::m_wnf_rundown ) )
                return nt_status_t::success;

            auto result = handler::subscribe_callback( );
            nt::ex_release_rundown_protection( &handler::m_wnf_rundown );
            return result;
        };

    WNF_STATE_NAME state_name{ 0 };
    state_name.Data[ 0 ] = static_cast< uint32_t >( 0x0d83063ea3be0875 & 0xFFFFFFFF );
    state_name.Data[ 1 ] = static_cast< uint32_t >( ( 0x0d83063ea3be0875 >> 32 ) & 0xFFFFFFFF );

    if ( nt::ex_subscribe_wnf_state_change(
        &handler::m_wnf_subscription,
        &state_name,
        3,
        nullptr,
        subscribe_callback,
        handler::m_wnf_ctx
    ) ) {
        nt::ex_unsubscribe_wnf_state_change( &handler::m_wnf_subscription );
        nt::ex_free_pool_with_tag( handler::m_wnf_ctx, oxorany( 'Wnfx' ) );
        handler::m_wnf_ctx = nullptr;
        return false;
    }
    
    if ( !callback::create_process( handler::process_callback ) )
        return false;

    if ( !callback::create_image( handler::image_callback ) )
        return false;

    return true;
}