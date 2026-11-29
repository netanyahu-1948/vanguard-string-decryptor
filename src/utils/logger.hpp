#pragma once

#include <spdlog/spdlog.h>
#include <spdlog/sinks/stdout_color_sinks.h>

namespace logger
{
    inline auto instance( )
    {
        static auto log = []( )
        {
            auto sink = spdlog::stdout_color_mt( "vanguard-resolver" );

            sink->set_pattern( "%^\033[1m{%n:%l}%$ \033[1m%v\033[0m" );
            sink->set_level( spdlog::level::debug );

            return sink;
        }( );

        return log;
    }

    template<typename... Args>
    inline auto debug( spdlog::format_string_t<Args...> fmt, Args&&... args ) -> void
    {
        instance( )->debug( fmt, std::forward<Args>( args )... );
    }

    template<typename... Args>
    inline auto info( spdlog::format_string_t<Args...> fmt, Args&&... args ) -> void
    {
        instance( )->info( fmt, std::forward<Args>( args )... );
    }

    template<typename... Args>
    inline auto warn( spdlog::format_string_t<Args...> fmt, Args&&... args ) -> void
    {
        instance( )->warn( fmt, std::forward<Args>( args )... );
    }

    template<typename... Args>
    inline auto error( spdlog::format_string_t<Args...> fmt, Args&&... args ) -> void
    {
        instance( )->error( fmt, std::forward<Args>( args )... );
    }
}
