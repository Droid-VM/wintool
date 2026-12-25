cmake_minimum_required(VERSION 3.20)
project(wintool VERSION 0.1.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(Threads REQUIRED)
find_package(CURL 7.85 REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(LibXml2 REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Git REQUIRED)
find_program(MAKE_EXE NAMES gmake make REQUIRED)

set(libs "${PROJECT_SOURCE_DIR}/libs")
set(deps "${PROJECT_BINARY_DIR}/deps")
set(helper "${PROJECT_SOURCE_DIR}/cmake/prepare-libs.sh")
set(patcher "${PROJECT_SOURCE_DIR}/scripts/patch.sh")
file(GLOB patches CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/patches/*/*.patch")
add_custom_target(patched COMMAND bash "${patcher}" DEPENDS "${patcher}" ${patches} VERBATIM)
set(inputs "${helper}" "${patcher}" ${patches})
foreach(lib fatfs hivex jsoncpp libmspack libudfread ntfs-3g wimlib)
  if(NOT EXISTS "${libs}/${lib}/.git")
    message(FATAL_ERROR "Missing libs/${lib}. Run: git submodule update --init --recursive")
  endif()
  execute_process(COMMAND "${GIT_EXECUTABLE}" rev-parse --absolute-git-dir
    WORKING_DIRECTORY "${libs}/${lib}" OUTPUT_VARIABLE gitdir OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY)
  list(APPEND inputs "${gitdir}/HEAD" "${gitdir}/index")
endforeach()

set(N "${deps}/ntfs-3g")
set(W "${deps}/wimlib")
set(H "${deps}/hivex")
set(F "${libs}/fatfs/source")
set(U "${libs}/libudfread/src")
set(ntfs_files mkntfs utils attrdef boot sd)
list(TRANSFORM ntfs_files REPLACE "^(.+)$" "${N}/ntfsprogs/\\1.c")
set(archives "${W}/.libs/libwim.a" "${N}/libntfs-3g/.libs/libntfs-3g.a" "${H}/lib/.libs/libhivex.a")
add_custom_command(OUTPUT "${deps}/ready" BYPRODUCTS ${ntfs_files} ${archives}
  COMMAND "${CMAKE_COMMAND}" -E env "CC=${CMAKE_C_COMPILER}" "MAKE=${MAKE_EXE}"
    bash "${helper}" "${libs}" "${deps}"
  DEPENDS patched ${inputs} VERBATIM)
add_custom_target(prepare_libs DEPENDS "${deps}/ready")

set(J "${libs}/jsoncpp")
add_library(wt_json STATIC "${J}/src/lib_json/json_reader.cpp" "${J}/src/lib_json/json_value.cpp"
    "${J}/src/lib_json/json_writer.cpp")
target_include_directories(wt_json PUBLIC "${J}/include")
add_library(wt_disk STATIC src/disk.cpp)
add_library(wt_udf STATIC "${U}/udfread.c" "${U}/default_blockinput.c" "${U}/ecma167.c")
target_compile_definitions(wt_udf PRIVATE HAVE_FCNTL_H=1 HAVE_UNISTD_H=1 HAVE_PTHREAD_H=1 HAVE_PREAD=1)
target_include_directories(wt_udf PUBLIC "${U}")
add_library(wt_fat STATIC src/fat.c "${F}/ff.c" "${F}/ffunicode.c")
target_include_directories(wt_fat PRIVATE "${F}")
add_library(wt_ntfs STATIC src/ntfs.c ${ntfs_files})
target_compile_definitions(wt_ntfs PRIVATE HAVE_CONFIG_H=1)
target_include_directories(wt_ntfs PRIVATE "${N}" "${N}/include" "${N}/include/ntfs-3g" "${N}/ntfsprogs")
# Only the CAB decoder and its three compressed folder formats are required.
set(M "${libs}/libmspack/libmspack/mspack")
add_library(wt_cab STATIC src/cabinet.cpp "${M}/system.c" "${M}/cabd.c" "${M}/mszipd.c" "${M}/qtmd.c" "${M}/lzxd.c")
target_include_directories(wt_cab PRIVATE "${M}")
target_compile_definitions(wt_cab PRIVATE SIZEOF_OFF_T=8 _FILE_OFFSET_BITS=64 HAVE_FSEEKO=1)
add_executable(wintool src/main.cpp src/media.cpp src/bcd.cpp src/jobs.cpp
  src/uup.cpp src/uup_api.cpp src/uup_image.cpp src/psf.cpp src/servicing_stack.cpp src/stack_install.cpp src/pe_version.cpp src/sysprep.cpp src/manifest.cpp src/package_cabinet.cpp src/component.cpp src/csi_paths.cpp src/csi_identity.cpp src/csi_mark.cpp src/file_security.cpp src/hive_edit.cpp src/hive_log.cpp src/perf_counter.cpp src/perf_ini.cpp src/task_registration.cpp src/winsock.cpp src/network_protocol.cpp src/firewall_registration.cpp src/mof_schema.cpp src/mof_tpm.cpp src/wmi_repository.cpp src/wmi_store.cpp src/mof_compiler.cpp src/wmi_baseline.cpp src/inf_media.cpp src/driver_inf.cpp src/inf.cpp src/driver_store.cpp src/registry_action.cpp src/registry_txn.cpp src/catalog.cpp src/catdb.cpp src/delta.cpp src/delta_lz.cpp src/delta_pe.cpp src/delta_cli.cpp src/reversal.cpp src/cbs.cpp src/cbs_graph.cpp src/mumx.cpp src/zip.cpp src/appx_package.cpp src/update_catalog.cpp src/image_export.cpp)
foreach(target wt_udf wt_fat wt_ntfs wintool)
  add_dependencies(${target} prepare_libs)
endforeach()
target_include_directories(wintool PRIVATE "${libs}/wimlib/include" "${libs}/hivex/include")
target_link_libraries(wintool PRIVATE wt_cab wt_disk wt_udf "${W}/.libs/libwim.a" wt_ntfs
  "${N}/libntfs-3g/.libs/libntfs-3g.a" wt_fat "${H}/lib/.libs/libhivex.a" wt_json Threads::Threads CURL::libcurl OpenSSL::Crypto LibXml2::LibXml2 ZLIB::ZLIB)
install(TARGETS wintool RUNTIME DESTINATION bin)

enable_testing()
add_executable(hive_compact_test tests/hive_compact_test.cpp src/hive_edit.cpp src/file_security.cpp)
add_dependencies(hive_compact_test prepare_libs)
target_include_directories(hive_compact_test PRIVATE src "${libs}/hivex/include")
target_link_libraries(hive_compact_test PRIVATE "${H}/lib/.libs/libhivex.a" Threads::Threads ZLIB::ZLIB)
add_test(NAME hive_compact COMMAND hive_compact_test)
add_executable(declarations_test tests/declarations_test.cpp src/component.cpp src/csi_identity.cpp src/csi_paths.cpp
  src/manifest.cpp src/catalog.cpp src/delta.cpp src/delta_lz.cpp src/delta_pe.cpp src/file_security.cpp
  src/hive_edit.cpp src/firewall_registration.cpp src/network_protocol.cpp src/winsock.cpp src/perf_counter.cpp
  src/task_registration.cpp src/delta_cli.cpp src/reversal.cpp src/registry_action.cpp)
add_dependencies(declarations_test prepare_libs)
target_include_directories(declarations_test PRIVATE src "${libs}/hivex/include" "${libs}/wimlib/include")
target_link_libraries(declarations_test PRIVATE wt_cab "${H}/lib/.libs/libhivex.a" wt_json "${W}/.libs/libwim.a"
  "${N}/libntfs-3g/.libs/libntfs-3g.a" Threads::Threads OpenSSL::Crypto LibXml2::LibXml2 ZLIB::ZLIB)
add_test(NAME declarations COMMAND declarations_test)
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  # Skipped unless WINTOOL_TEST_ISO_DISK names a disk built from Microsoft's media.
  add_test(NAME feature_dcs
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/feature_dcs_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(feature_dcs PROPERTIES SKIP_RETURN_CODE 77)
endif()
