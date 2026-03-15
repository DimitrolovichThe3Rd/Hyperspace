#pragma once
#define irp_mj_create 0x00
#define irp_mj_close 0x02
#define irp_mj_device_control 0x0E
#define irp_mj_maximum_function 0x1B
#define irp_mj_cleanup 18
#define do_device_initializing 0x00000080
#define do_buffered_io 0x00000004
#define do_direct_io 0x00000010
#define do_power_pagable 0x00002000
#define file_device_secure_open 0x00000100