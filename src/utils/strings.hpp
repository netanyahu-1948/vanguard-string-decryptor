#pragma once

#include <cstdint>
#include <string>

namespace strings
{
    inline auto decode( std::uint64_t text, bool is_utf_16, bool& terminated ) -> std::string
    {
        terminated = false;

        const auto bits = is_utf_16 ? 16 : 8;
        const auto mask = is_utf_16 ? 0xffffu : 0xffu;

        std::string out;
        out.reserve( 64 / bits );

        for ( int shift = 0; shift < 64; shift += bits )
        {
            const auto remaining = text >> shift;
            const auto unit = remaining & mask;

            if ( unit == 0 )
            {
                if ( remaining != 0 )
                    return { };

                terminated = true;
                return out;
            }

            if ( unit < 0x20 || unit > 0x7e )
                return { };

            out.push_back( static_cast<char>( unit ) );
        }

        return out;
    }

    inline auto decode( std::uint64_t text ) -> std::string
    {
        const auto is_utf_16 = ( text & 0xff00ff00ff00ff00ull ) == 0;
        bool terminated = false;

        return decode( text, is_utf_16, terminated );
    }
}
