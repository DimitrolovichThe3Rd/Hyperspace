#pragma once

namespace eac {
    std::uint64_t m_module_base{ };
    std::uint32_t m_module_size{ };

    std::uint64_t m_allocate_virtual{ };
    std::uint64_t m_free_virtual{ };

    std::uint64_t m_page_memory{ };
    std::uint64_t m_protect_virtual{ };

    std::uint64_t m_create_callback{ };

    std::uint64_t m_read_virtual{ };
    std::uint64_t m_write_virtual{ };

    std::uint64_t m_attach_process{ };
    std::uint64_t m_detach_process{ };

    struct control_t {
        void* m_control_type;
    };

    struct protect_control_t : public control_t {
        void* m_address;
        std::size_t m_size;
        int m_new_protection;
        int m_old_protection;
    };

    struct read_control_t : public control_t {
        void* m_source_address;
        std::size_t m_size;
        void* m_destination_buffer;
        std::size_t m_bytes_read;
    };

    struct write_control_t : public control_t {
        void* m_source_buffer;
        std::size_t m_size;
        void* m_destination_address;
        std::size_t m_bytes_written;
    };

    struct query_control_t : public control_t {
        void* m_address;
        std::uint32_t m_information_class;
        std::uint32_t m_padding;
        void* m_information_buffer;
        std::uint32_t m_information_length;
        std::uint32_t m_return_length;
    };

    struct flush_control_t : public control_t {
        void* m_address;
        std::uint64_t m_region_size;
        std::uint32_t m_status;
        std::uint64_t m_info;
    };
}