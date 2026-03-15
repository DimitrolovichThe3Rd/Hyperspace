
namespace std {
    char to_lower( char c ) {
        if ( c >= 'A' && c <= 'Z' )
            return c + ( 'a' - 'A' );
        return c;
    }

    const char* strstr( const char* haystack, const char* needle ) {
        if ( !haystack || !needle )
            return nullptr;

        if ( *needle == '\0' )
            return haystack;

        for ( ; *haystack != '\0'; ++haystack ) {
            const char* h = haystack;
            const char* n = needle;

            while ( *h != '\0' && *n != '\0' && *h == *n ) {
                ++h;
                ++n;
            }

            if ( *n == '\0' )
                return haystack;
        }

        return nullptr;
    }


    unsigned long strtoul(
        const char* str,
        char** endptr,
        int base
    ) {
        while ( *str == ' ' || *str == '\t' || *str == '\n' || *str == '\r' )
            str++;

        bool negative = false;
        if ( *str == '-' ) {
            negative = true;
            str++;
        }
        else if ( *str == '+' ) {
            str++;
        }

        if ( base == 0 ) {
            if ( *str == '0' ) {
                str++;
                if ( *str == 'x' || *str == 'X' ) {
                    base = 16;
                    str++;
                }
                else {
                    base = 8;
                }
            }
            else {
                base = 10;
            }
        }
        else if ( base == 16 ) {
            if ( *str == '0' && ( *( str + 1 ) == 'x' || *( str + 1 ) == 'X' ) ) {
                str += 2;
            }
        }

        unsigned long result = 0;
        bool valid_digit_found = false;

        while ( *str ) {
            int digit;

            if ( *str >= '0' && *str <= '9' ) {
                digit = *str - '0';
            }
            else if ( *str >= 'a' && *str <= 'z' ) {
                digit = *str - 'a' + 10;
            }
            else if ( *str >= 'A' && *str <= 'Z' ) {
                digit = *str - 'A' + 10;
            }
            else {
                break;
            }

            if ( digit >= base ) {
                break;
            }

            valid_digit_found = true;

            if ( result > ( ULONG_MAX - digit ) / base ) {
                result = ULONG_MAX;
                break;
            }

            result = result * base + digit;
            str++;
        }

        if ( endptr ) {
            *endptr = const_cast< char* >( valid_digit_found ? str : str - valid_digit_found );
        }

        return negative ? static_cast< unsigned long >( -static_cast< long >( result ) ) : result;
    }

    const char* str_str(
        const char* haystack,
        const char* needle
    ) {
        if ( !haystack || !needle )
            return nullptr;

        if ( !*needle )
            return haystack;

        const char* p1 = haystack;
        while ( *p1 ) {
            const char* p1_begin = p1;
            const char* p2 = needle;

            while ( *p1 && *p2 && ( *p1 == *p2 ) ) {
                p1++;
                p2++;
            }

            if ( !*p2 )
                return p1_begin;

            p1 = p1_begin + 1;
        }

        return nullptr;
    }

    int tolower( int c ) {
        if ( c >= 'A' && c <= 'Z' ) {
            return c + ( 'a' - 'A' );
        }
        return c;
    }

    char* strtolower( char* str ) {
        for ( char* p = str; *p != '\0'; ++p ) {
            *p = static_cast< char >( tolower( *p ) );
        }
        return str;
    }

    void* memcpy(
        void* dest,
        const void* src,
        size_t len
    ) {
        char* d = ( char* )dest;
        const char* s = ( const char* )src;
        while ( len-- )
            *d++ = *s++;
        return d - reinterpret_cast<char>( dest );
    }

    int wcscmp(
        const wchar_t* s1,
        const wchar_t* s2
    ) {
        while ( *s1 == *s2++ )
            if ( *s1++ == '\0' )
                return ( 0 );

        return ( *( const unsigned int* )s1 - *( const unsigned int* )--s2 );
    }

    std::int32_t strcmp(
        const char* string,
        const char* string_cmp
    ) {
        while ( *string != '\0' ) {
            if ( *string != *string_cmp )
                break;
            string++;
            string_cmp++;
        }
        return *string - *string_cmp;
    }

    std::size_t strlen(
        const char* str
    ) {
        const char* s;
        for ( s = str; *s; ++s );
        return ( s - str );
    }

    bool strstr_lowercase( const char* haystack, const char* needle ) {
        if ( !haystack || !needle )
            return false;

        auto haystack_len = std::strlen( haystack );
        auto needle_len = std::strlen( needle );

        if ( needle_len > haystack_len )
            return false;

        for ( std::size_t i = 0; i <= haystack_len - needle_len; i++ ) {
            bool match = true;
            for ( std::size_t j = 0; j < needle_len; j++ ) {
                if ( to_lower( haystack[ i + j ] ) != to_lower( needle[ j ] ) ) {
                    match = false;
                    break;
                }
            }
            if ( match )
                return true;
        }
        return false;
    }
}