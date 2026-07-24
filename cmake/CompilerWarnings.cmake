# Shared warning configuration. Call pmx_set_warnings(<target> [STRICT]).
#
# We keep warnings loud on our own code but do NOT treat-as-errors by default:
# this is a scaffold and third-party headers drift. Flip PMX_WERROR to tighten.

option(PMX_WERROR "Treat ProxiMight warnings as errors" OFF)

function(pmx_set_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE
            /W4
            /permissive-
            /wd4996   # allow POSIX-ish names / deprecated CRT in scaffold
            /wd4204   # non-constant aggregate initializer (we use C99 idioms)
        )
        if(PMX_WERROR)
            target_compile_options(${target} PRIVATE /WX)
        endif()
        target_compile_definitions(${target} PRIVATE
            _CRT_SECURE_NO_WARNINGS
            WIN32_LEAN_AND_MEAN
            NOMINMAX
        )
    else()
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wshadow -Wpointer-arith -Wcast-align
            -Wstrict-prototypes -Wmissing-prototypes -Wno-unused-parameter
        )
        if(PMX_WERROR)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()
