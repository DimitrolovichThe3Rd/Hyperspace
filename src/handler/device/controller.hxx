#pragma once

namespace controller {
	nt_status_t unsupported( device_object_t* device_object, iop_irp_t* irp ) {
		irp->m_io_status.m_information = 0;
		irp->m_io_status.m_status = nt_status_t::success;
		nt::iof_complete_request( irp, 0 );
		return nt_status_t::success;
	}

	nt_status_t create( device_object_t* device_object, iop_irp_t* irp ) {
		nt::dbg_print( oxorany( "[c_controller] create: IOCTL received\n" ) );

		irp->m_io_status.m_information = 0;
		irp->m_io_status.m_status = nt_status_t::success;
		nt::iof_complete_request( irp, 0 );
		return nt_status_t::success;
	}

	nt_status_t close( device_object_t* device_object, iop_irp_t* irp ) {
		nt::dbg_print( oxorany( "[c_controller] close: IOCTL received\n" ) );

		irp->m_io_status.m_information = 0;
		irp->m_io_status.m_status = nt_status_t::success;
		nt::iof_complete_request( irp, 0 );
		return nt_status_t::success;
	}

	nt_status_t device_control( device_object_t* device_object, iop_irp_t* irp ) {
		nt::dbg_print( oxorany( "[c_controller] device_control: IOCTL received\n" ) );

		irp->m_io_status.m_information = 0;
		irp->m_io_status.m_status = nt_status_t::success;
		nt::iof_complete_request( irp, 0 );
		return nt_status_t::success;
	}
}