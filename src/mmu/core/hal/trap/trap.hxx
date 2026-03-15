#pragma once

extern "C" std::uint64_t m_halp_stall_counter = 0;
extern "C" void halp_tsc_query_counter_ordered( std::uint64_t a1, std::uint64_t a2 );
extern "C" void kd_trap_hk( std::uint64_t a1, std::uint64_t a2 );
extern "C" std::uint64_t kd_trap_org = 0;
extern "C" std::uint64_t restore_context( context_return_t* );
extern "C" std::uint64_t get_r12( );
extern "C" void set_r12( std::uint64_t new_r12 );
extern "C" std::uint64_t get_r13( );
extern "C" void set_r13( std::uint64_t new_r13 );
extern "C" std::uint64_t m_is_hooked_called = 0;

extern "C" void ke_bug_check( ) {

}

extern"C" std::uint64_t get_exception_context( ) {
	return true;
}

extern"C" std::uint64_t get_exception_record( ) {
	/*
	Find :
		nt!KeStallExecutionProcessor+0x120
		nt!KeFreezeExecution+0x110
		//nt!KdEnterDebugger+0x6dba
		nt!KdpReport+0x74
		nt!KdpTrap+0x160
		nt!KdTrap+0x2d
		nt!KiDispatchException+0x177

	todo :
		Increase code efficiency by recognize irrevalent calls and return early.
	*/

	//bool
	//	bKeStallExecutionProcessor = false,
	//	bKeFreezeExecution = false,
	//	bKdpReport = false,
	//	bKdpTrap = false,
	//	bKdTrap = false,
	//	bKiDispatchException = false
	//	;

	//auto traceResult = DoStackTrace( [ & ]( void** stack_current ) -> BOOLEAN {
	//	if ( *( u64* )stack_current == 0 )
	//		return FALSE;

	//	if ( !bKeStallExecutionProcessor ) {
	//		if ( *( u64* )stack_current > ( u64 )KeStallExecutionProcessor + 0x50 &&
	//			*( u64* )stack_current - ( u64 )KeStallExecutionProcessor < 0x200 )
	//			bKeStallExecutionProcessor = true;

	//		return FALSE;
	//	}

	//	if ( !bKeFreezeExecution ) {
	//		if ( *( u64* )stack_current > KeFreezeExecution + 0x50 &&
	//			*( u64* )stack_current - KeFreezeExecution < 0x200 )
	//			bKeFreezeExecution = true;

	//		return FALSE;
	//	}

	//	if ( !bKdpReport ) {
	//		if ( *( u64* )stack_current > KdpReport + 0x50 &&
	//			*( u64* )stack_current - KdpReport < 0x150 )
	//			bKdpReport = true;

	//		return FALSE;
	//	}

	//	if ( !bKdpTrap ) {
	//		if ( *( u64* )stack_current > KdpTrap + 0x50 &&
	//			*( u64* )stack_current - KdpTrap < 0x250 )
	//			bKdpTrap = true;

	//		return FALSE;
	//	}

	//	if ( !bKdTrap ) {
	//		if ( *( u64* )stack_current > KdTrap &&
	//			*( u64* )stack_current - KdTrap < 0x50 )
	//			bKdTrap = true;

	//		return FALSE;
	//	}

	//	if ( !bKiDispatchException ) {
	//		if ( *( u64* )stack_current > KiDispatchException + 0x100 &&
	//			*( u64* )stack_current - KiDispatchException < 0x400 )
	//			bKiDispatchException = true;

	//		return FALSE;
	//	}

	//	return TRUE;

	//	}, _AddressOfReturnAddress( ), true );

	//return traceResult;
	return true;
}

extern"C" void exception_handler( exception_record_t* exceptionRecord, context_t* context ) {

}