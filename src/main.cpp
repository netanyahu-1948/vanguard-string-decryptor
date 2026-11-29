#include <array>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <algorithm>
#include <vector>

#include <cstdint>
#include <cstdlib>
#include <cstddef>

#include <LIEF/PE.hpp>
#include <capstone/capstone.h>

#include <globals.hpp>
#include <utils/strings.hpp>
#include <utils/logger.hpp>

int main(int argc, char** argv)
{
    if ( argc < 2 )
    {
        logger::warn("usage: {} <vgk.sys>", argv[0]);
        return EXIT_FAILURE;
    }

    auto vgk = LIEF::PE::Parser::parse(argv[1]);
    if ( !vgk )
    {
        logger::error("incorrect path! file doesn't exist: {}", argv[1]);
        return EXIT_FAILURE;
    }

    logger::info("vanguard version: {}", vanguard::version);

    auto image_base = vgk->optional_header( ).imagebase( );

    auto grfn1_section = vgk->get_section(".grfn1");
    auto stub0_section = vgk->get_section(".stub0");
    auto text_section = vgk->get_section(".text");

    auto get_immediates = [&]( ) -> std::vector<vanguard::imm64> {
        std::vector<vanguard::imm64> immediates;
        csh handle;

        if ( cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK )
        {
            logger::error("failed to open capstone");
            return immediates;
        }

        if ( cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK || cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON) != CS_ERR_OK )
        {
            logger::error("failed to configure capstone??");
            cs_close(&handle);
            return immediates;
        }

        auto get_section_immediates = [&](auto section)
        {
            if (!section)
                return;

            auto content = section->content( );
            auto data = content.data( );
            auto size = content.size( );
            auto address = image_base + section->virtual_address( );

            auto insn = cs_malloc(handle);
            while ( cs_disasm_iter(handle, &data, &size, &address, insn) )
            {
                if ( insn->id != X86_INS_MOV && insn->id != X86_INS_MOVABS )
                    continue;

                auto x86 = insn->detail->x86;

                if ( x86.op_count != 2 || x86.operands[0].type != X86_OP_REG || x86.operands[1].type != X86_OP_IMM || x86.encoding.imm_size != 8 )
                    continue;

                immediates.push_back({
                    .section = std::string(section->name( )),

                    .address = static_cast<uintptr_t>(insn->address),
                    .value = static_cast<uint64_t>(x86.operands[1].imm),
                });
            }

            cs_free(insn, 1);
        };

        get_section_immediates(grfn1_section);
        get_section_immediates(stub0_section);
        get_section_immediates(text_section);

        cs_close(&handle);
        return immediates;
    };

    auto immediates = get_immediates( );
    for ( size_t i = 0; i < immediates.size( ); ++i )
    {
        auto immediate = immediates[i];

        if (std::find(vanguard::xor_key.begin( ), vanguard::xor_key.end( ), immediate.value) != vanguard::xor_key.end( ))
            continue;

        auto str = immediate.value ^ vanguard::xor_key[ 0 ];
        
        auto terminated = false;
        auto is_utf_16 = (str & 0xff00ff00ff00ff00ull) == 0;
        auto c_size = is_utf_16 ? 4 : 8;

        auto decoded_c = strings::decode( str, is_utf_16, terminated );

        if (decoded_c.empty( ))
            continue;

        std::string decoded_str = decoded_c;

        size_t j = 1;
        size_t k = i;

        while ( j < vanguard::xor_key.size( ) )
        {
            auto limit = std::min( immediates.size( ), k + 1 + 5 );
            auto found = false;

            for ( size_t n = k + 1; n < limit; ++n )
            {
                auto string = immediates[ n ].value ^ vanguard::xor_key[ j ];
                auto decoded_char = strings::decode( string );

                if ( decoded_char.empty( ) )
                    continue;

                decoded_str += decoded_char;
                k = n;
                ++j;
                found = true;
                break;
            }

            if ( !found ) break;
        }

        logger::info("(vgk.sys + {:#x}) {}", immediate.address, decoded_str);
    }

    return EXIT_SUCCESS;
}
