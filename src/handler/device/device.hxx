#pragma once

namespace device {
	unicode_string_t m_device_name;
	driver_object_t* m_driver_object = nullptr;

	void unload( driver_object_t* driver_object ) {
		m_driver_object = nullptr;
	}

	nt_status_t create( driver_object_t* driver_object, unicode_string_t* device_path ) {
		m_driver_object = driver_object;
		driver_object->driver_unload = &unload;
		
		nt::dbg_print( oxorany( "[c_device] create: Driver object: 0x%p\n" ), driver_object );
		return nt_status_t::success;
	}

	bool init( ) {
		nt::rtl_init_unicode_string( &m_device_name, L"\\Driver\\hyperspace" );
		nt::dbg_print( oxorany( "[c_device] init: driver: %wZ\n" ), &m_device_name );

		auto result = nt::io_create_driver( &m_device_name, &create );
		if ( result ) {
			nt::dbg_print( oxorany( "[c_device] init: Could not create driver: 0x%08X\n" ), result );
			return false;
		}

		return true;
	}
}