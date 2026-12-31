# Shared warning configuration. Call pmx_set_warnings(<target> [STRICT]).
#
# PMX_WERROR=ON must build the whole tree without a warning (the windows-werror
# preset, and CI). It is OFF by default so that a new compiler with a new warning
# cannot stop someone from building at all. Third-party headers are marked SYSTEM,
# so a warning that appears here is ours.

option(PMX_WERROR "Treat ProxiMight warnings as errors" OFF)

function(pmx_set_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE
            /W4
            /permissive-
            /sdl      # extra security checks; before /wd4996, which it re-enables
            /wd4996   # allow POSIX-ish names / deprecated CRT in scaffold
            /wd4204   # non-constant aggregate initializer (we use C99 idioms)
            # APIENTRY is defined by glfw3.h and again by the Windows SDK. The
            # definitions agree, but the warning lands in our sources.
            /wd4005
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
            -Wno-missing-field-initializers
        )
        if(PMX_WERROR)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()
