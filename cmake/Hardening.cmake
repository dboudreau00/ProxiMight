# Exploit mitigations and reproducible output for optimised MSVC builds. Applied
# to the whole tree, dependencies included. Debug builds are left alone.

option(PMX_HARDEN "Build with exploit mitigations (optimised MSVC builds)" ON)

if(PMX_HARDEN AND MSVC)
  set(_opt "$<NOT:$<CONFIG:Debug>>")
  set(_c "$<AND:${_opt},$<COMPILE_LANGUAGE:C,CXX>>")

  # /Brepro: no timestamps, so the same source gives the same bytes.
  add_compile_options("$<${_c}:/guard:cf;/Brepro>")
  add_link_options("$<${_opt}:/guard:cf;/DYNAMICBASE;/NXCOMPAT;/Brepro;/INCREMENTAL:NO;/OPT:REF;/OPT:ICF>")
  # Libraries come from the system folder and never from beside the program: it runs with
  # administrator rights, and its folder may be one that others can write to. The flag
  # covers what the program imports, but not what those libraries import in turn, which is
  # looked for beside the program before main() runs (Secur32 wants SspiCli, OpenGL32
  # wants GLU32). So every library that is not on Windows' list of known ones, which are
  # never searched for, is loaded late: main() calls SetDefaultDllDirectories() first.
  # 4199: a program that does not use one of them has nothing to delay.
  add_link_options("$<${_opt}:/DEPENDENTLOADFLAG:0x800;/IGNORE:4199;delayimp.lib>")
  foreach(_dll opengl32 dwmapi iphlpapi crypt32 secur32 bcrypt fwpuclnt)
    add_link_options("$<${_opt}:/DELAYLOAD:${_dll}.dll>")
  endforeach()
  # The PDB's file name only, not the build machine's path to it.
  add_link_options("$<${_opt}:/PDBALTPATH:%_PDB%>")

  if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    add_link_options("$<${_opt}:/HIGHENTROPYVA>")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "AMD64|x86_64")
      add_link_options("$<${_opt}:/CETCOMPAT>")
    endif()
  endif()

  # An optional Visual Studio component. Without its libraries /Qspectre would
  # leave the C runtime unmitigated, so it is all or nothing.
  get_filename_component(_vc "${CMAKE_LINKER}" DIRECTORY)
  set(_spectre "${_vc}/../../../lib/spectre/x64")
  if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND EXISTS "${_spectre}/libcmt.lib")
    get_filename_component(_spectre "${_spectre}" ABSOLUTE)
    add_compile_options("$<${_c}:/Qspectre>")
    add_link_options("$<${_opt}:/LIBPATH:${_spectre}>")
    message(STATUS "Spectre-mitigated libraries found: /Qspectre is on")
  else()
    message(STATUS "Spectre-mitigated libraries not installed: /Qspectre is off")
  endif()
endif()
