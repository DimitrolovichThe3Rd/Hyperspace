#pragma once

namespace hal {
	namespace trap {
		bool initialize( ) {
			auto halp_stall_counter = nt::get_halp_stall_counter( );
			if ( !halp_stall_counter ) return false;


		}
	}
}