cmake_minimum_required(VERSION 3.20)
project(wintool VERSION 0.1.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(Threads REQUIRED)
find_package(CURL 7.85 REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(LibXml2 REQUIRED)
find_package(ZLIB REQUIRED)
find_library(ZSTD_LIBRARY NAMES zstd ONLY_CMAKE_FIND_ROOT_PATH)
find_path(ZSTD_INCLUDE_DIR NAMES zstd.h ONLY_CMAKE_FIND_ROOT_PATH)
find_library(EXT2FS_LIBRARY NAMES ext2fs ONLY_CMAKE_FIND_ROOT_PATH)
find_library(COM_ERR_LIBRARY NAMES com_err ONLY_CMAKE_FIND_ROOT_PATH)
find_path(EXT2FS_INCLUDE_DIR NAMES ext2fs/ext2fs.h ONLY_CMAKE_FIND_ROOT_PATH)
if(NOT CMAKE_CROSSCOMPILING)
  if(NOT ZSTD_LIBRARY)
    find_library(ZSTD_LIBRARY NAMES zstd)
  endif()
  if(NOT ZSTD_INCLUDE_DIR)
    find_path(ZSTD_INCLUDE_DIR NAMES zstd.h)
  endif()
  if(NOT EXT2FS_LIBRARY)
    find_library(EXT2FS_LIBRARY NAMES ext2fs)
  endif()
  if(NOT COM_ERR_LIBRARY)
    find_library(COM_ERR_LIBRARY NAMES com_err)
  endif()
  if(NOT EXT2FS_INCLUDE_DIR)
    find_path(EXT2FS_INCLUDE_DIR NAMES ext2fs/ext2fs.h)
  endif()
endif()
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
add_library(wt_disk STATIC src/disk.cpp src/partition_nodes.cpp src/image_lock.cpp src/vhdx.cpp src/vhdx_chain.cpp
    src/winvdisks/wvd.c src/winvdisks/fmt_vhdx.c src/winvdisks/strerror.c)
if(ZSTD_LIBRARY AND ZSTD_INCLUDE_DIR)
  target_compile_definitions(wt_disk PRIVATE WT_HAVE_ZSTD=1)
  target_include_directories(wt_disk PRIVATE "${ZSTD_INCLUDE_DIR}")
  target_link_libraries(wt_disk PRIVATE "${ZSTD_LIBRARY}")
endif()
add_library(wt_udf STATIC "${U}/udfread.c" "${U}/default_blockinput.c" "${U}/ecma167.c")
target_compile_definitions(wt_udf PRIVATE HAVE_FCNTL_H=1 HAVE_UNISTD_H=1 HAVE_PTHREAD_H=1 HAVE_PREAD=1)
target_include_directories(wt_udf PUBLIC "${U}")
add_library(wt_fat STATIC src/fat.c "${F}/ff.c" "${F}/ffunicode.c")
target_include_directories(wt_fat PRIVATE "${F}")
# src/mkntfs_wrap.c includes mkntfs.c, as src/ntfs_resize_wrap.c does ntfsresize.c.
set(ntfs_sources ${ntfs_files})
list(REMOVE_ITEM ntfs_sources "${N}/ntfsprogs/mkntfs.c")
add_library(wt_ntfs STATIC src/ntfs.c src/ntfs_bcache.c src/ntfs_resize_wrap.c src/mkntfs_wrap.c ${ntfs_sources})
set_source_files_properties(src/mkntfs_wrap.c PROPERTIES OBJECT_DEPENDS "${N}/ntfsprogs/mkntfs.c")
target_compile_definitions(wt_ntfs PRIVATE HAVE_CONFIG_H=1)
target_include_directories(wt_ntfs PRIVATE "${N}" "${N}/include" "${N}/include/ntfs-3g" "${N}/ntfsprogs")
# Only the CAB decoder and its three compressed folder formats are required.
set(M "${libs}/libmspack/libmspack/mspack")
add_library(wt_cab STATIC src/cabinet.cpp "${M}/system.c" "${M}/cabd.c" "${M}/mszipd.c" "${M}/qtmd.c" "${M}/lzxd.c")
target_include_directories(wt_cab PRIVATE "${M}")
target_compile_definitions(wt_cab PRIVATE SIZEOF_OFF_T=8 _FILE_OFFSET_BITS=64 HAVE_FSEEKO=1)
add_executable(wintool src/main.cpp src/serve.cpp src/ublk.cpp src/media.cpp src/bcd.cpp src/jobs.cpp
  src/uup.cpp src/uup_api.cpp src/uup_apps.cpp src/uup_image.cpp src/psf.cpp src/servicing_stack.cpp src/stack_install.cpp src/pe_version.cpp src/sysprep.cpp src/manifest.cpp src/package_cabinet.cpp src/component.cpp src/csi_paths.cpp src/csi_identity.cpp src/csi_mark.cpp src/file_security.cpp src/hive_edit.cpp src/hive_log.cpp src/perf_counter.cpp src/perf_ini.cpp src/task_registration.cpp src/winsock.cpp src/network_protocol.cpp src/firewall_registration.cpp src/mof_schema.cpp src/mof_tpm.cpp src/wmi_repository.cpp src/wmi_store.cpp src/mof_compiler.cpp src/wmi_baseline.cpp src/inf_media.cpp src/driver_inf.cpp src/inf.cpp src/driver_store.cpp src/registry_action.cpp src/registry_txn.cpp src/catalog.cpp src/driver_sig.cpp src/microsoft_roots.cpp src/disk_ops.cpp src/catdb.cpp src/delta.cpp src/delta_lz.cpp src/delta_pe.cpp src/delta_cli.cpp src/reversal.cpp src/cbs.cpp src/cbs_graph.cpp src/mumx.cpp src/zip.cpp src/appx_package.cpp src/appx_provision.cpp src/update_catalog.cpp src/image_export.cpp src/tweaks.cpp src/sipolicy.cpp src/boot_diag.cpp src/ext2_fs.cpp src/keep_errno.c)
target_link_options(wintool PRIVATE "LINKER:--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free")
foreach(target wt_udf wt_fat wt_ntfs wintool)
  add_dependencies(${target} prepare_libs)
endforeach()
target_include_directories(wintool PRIVATE "${libs}/wimlib/include" "${libs}/hivex/include")
target_link_libraries(wintool PRIVATE wt_cab wt_disk wt_udf "${W}/.libs/libwim.a" wt_ntfs
  "${N}/libntfs-3g/.libs/libntfs-3g.a" wt_fat "${H}/lib/.libs/libhivex.a" wt_json Threads::Threads CURL::libcurl OpenSSL::Crypto LibXml2::LibXml2 ZLIB::ZLIB)
if(EXT2FS_LIBRARY AND EXT2FS_INCLUDE_DIR)
  target_compile_definitions(wintool PRIVATE WT_HAVE_EXT2FS=1)
  target_include_directories(wintool PRIVATE "${EXT2FS_INCLUDE_DIR}")
  target_link_libraries(wintool PRIVATE "${EXT2FS_LIBRARY}")
  if(COM_ERR_LIBRARY)
    target_link_libraries(wintool PRIVATE "${COM_ERR_LIBRARY}")
  endif()
endif()
install(TARGETS wintool RUNTIME DESTINATION bin)

enable_testing()
add_executable(bcd_debugtype_test tests/bcd_debugtype_test.cpp src/bcd.cpp)
add_dependencies(bcd_debugtype_test prepare_libs)
target_include_directories(bcd_debugtype_test PRIVATE src "${libs}/hivex/include")
target_link_libraries(bcd_debugtype_test PRIVATE wt_disk "${H}/lib/.libs/libhivex.a" wt_json)
add_test(NAME bcd_debugtype_regression COMMAND bcd_debugtype_test)
add_executable(hive_compact_test tests/hive_compact_test.cpp src/hive_edit.cpp src/file_security.cpp)
add_dependencies(hive_compact_test prepare_libs)
target_include_directories(hive_compact_test PRIVATE src "${libs}/hivex/include")
target_link_libraries(hive_compact_test PRIVATE "${H}/lib/.libs/libhivex.a" Threads::Threads ZLIB::ZLIB)
add_test(NAME hive_compact COMMAND hive_compact_test)
add_executable(vhdx_test tests/vhdx_test.cpp)
target_link_libraries(vhdx_test PRIVATE wt_disk ZLIB::ZLIB)
add_test(NAME vhdx COMMAND vhdx_test)
add_executable(vhdx_chain_test tests/vhdx_chain_test.cpp)
target_link_libraries(vhdx_chain_test PRIVATE wt_disk ZLIB::ZLIB)
add_test(NAME vhdx_chain COMMAND vhdx_chain_test)
add_executable(driver_store_components_test tests/driver_store_components_test.cpp
  src/driver_store.cpp src/inf.cpp src/driver_inf.cpp src/catalog.cpp src/driver_sig.cpp
  src/microsoft_roots.cpp src/hive_edit.cpp src/file_security.cpp)
add_dependencies(driver_store_components_test prepare_libs)
target_compile_definitions(driver_store_components_test PRIVATE WINTOOL_DRIVER_STORE_CORE_ONLY=1)
target_include_directories(driver_store_components_test PRIVATE src "${libs}/hivex/include")
target_link_libraries(driver_store_components_test PRIVATE "${H}/lib/.libs/libhivex.a" wt_json
  Threads::Threads OpenSSL::Crypto ZLIB::ZLIB)
add_test(NAME driver_store_components COMMAND driver_store_components_test)
add_executable(declarations_test tests/declarations_test.cpp src/component.cpp src/csi_identity.cpp src/csi_paths.cpp
  src/manifest.cpp src/catalog.cpp src/delta.cpp src/delta_lz.cpp src/delta_pe.cpp src/file_security.cpp
  src/hive_edit.cpp src/firewall_registration.cpp src/network_protocol.cpp src/winsock.cpp src/perf_counter.cpp
  src/task_registration.cpp src/delta_cli.cpp src/reversal.cpp src/registry_action.cpp)
add_dependencies(declarations_test prepare_libs)
target_include_directories(declarations_test PRIVATE src "${libs}/hivex/include" "${libs}/wimlib/include")
target_link_libraries(declarations_test PRIVATE wt_cab "${H}/lib/.libs/libhivex.a" wt_json "${W}/.libs/libwim.a"
  "${N}/libntfs-3g/.libs/libntfs-3g.a" Threads::Threads OpenSSL::Crypto LibXml2::LibXml2 ZLIB::ZLIB)
add_test(NAME declarations COMMAND declarations_test)
add_executable(cbs_graph_test tests/cbs_graph_test.cpp src/cbs_graph.cpp src/csi_identity.cpp src/csi_mark.cpp
  src/hive_edit.cpp src/file_security.cpp src/catalog.cpp)
add_dependencies(cbs_graph_test prepare_libs)
target_include_directories(cbs_graph_test PRIVATE src "${libs}/hivex/include")
target_link_libraries(cbs_graph_test PRIVATE "${H}/lib/.libs/libhivex.a" wt_json
  Threads::Threads OpenSSL::Crypto LibXml2::LibXml2 ZLIB::ZLIB)
add_test(NAME cbs_graph COMMAND cbs_graph_test)
add_executable(uup_apps_test tests/uup_apps_test.cpp src/uup_apps.cpp)
target_include_directories(uup_apps_test PRIVATE src)
target_link_libraries(uup_apps_test PRIVATE OpenSSL::Crypto LibXml2::LibXml2)
add_test(NAME uup_apps COMMAND uup_apps_test)
add_executable(uup_progress_test tests/uup_progress_test.cpp)
target_include_directories(uup_progress_test PRIVATE src)
target_link_libraries(uup_progress_test PRIVATE wt_json)
add_test(NAME uup_progress COMMAND uup_progress_test)
add_executable(mem_budget_test tests/mem_budget_test.cpp)
target_include_directories(mem_budget_test PRIVATE src)
target_link_libraries(mem_budget_test PRIVATE Threads::Threads ZLIB::ZLIB)
add_test(NAME mem_budget COMMAND mem_budget_test)
add_executable(spill_store_test tests/spill_store_test.cpp)
target_include_directories(spill_store_test PRIVATE src)
target_link_libraries(spill_store_test PRIVATE Threads::Threads ZLIB::ZLIB)
add_test(NAME spill_store COMMAND spill_store_test)
add_executable(disk_rollback_test tests/disk_rollback_test.cpp)
target_include_directories(disk_rollback_test PRIVATE src)
target_link_libraries(disk_rollback_test PRIVATE wt_disk Threads::Threads ZLIB::ZLIB)
add_test(NAME disk_rollback COMMAND disk_rollback_test)
add_executable(delta_parallel_test tests/delta_parallel_test.cpp src/delta.cpp src/delta_lz.cpp
  src/delta_pe.cpp src/delta_cli.cpp src/reversal.cpp)
add_dependencies(delta_parallel_test prepare_libs)
target_include_directories(delta_parallel_test PRIVATE src "${libs}/wimlib/include")
target_link_libraries(delta_parallel_test PRIVATE "${W}/.libs/libwim.a" "${N}/libntfs-3g/.libs/libntfs-3g.a"
  Threads::Threads OpenSSL::Crypto ZLIB::ZLIB)
add_test(NAME delta_parallel COMMAND delta_parallel_test)
add_executable(zip_test tests/zip_test.cpp src/zip.cpp)
target_include_directories(zip_test PRIVATE src)
target_link_libraries(zip_test PRIVATE ZLIB::ZLIB)
add_test(NAME zip COMMAND zip_test)
add_executable(appx_security_test tests/appx_security_test.cpp src/appx_package.cpp)
target_include_directories(appx_security_test PRIVATE src)
target_link_libraries(appx_security_test PRIVATE OpenSSL::Crypto LibXml2::LibXml2)
add_test(NAME appx_security COMMAND appx_security_test "${PROJECT_SOURCE_DIR}/tests/appx_security.txt")
add_executable(keep_errno_test tests/keep_errno_test.c src/keep_errno.c)
add_test(NAME keep_errno COMMAND keep_errno_test)
add_executable(ntfs_bcache_test tests/ntfs_bcache_test.c src/ntfs_bcache.c)
target_include_directories(ntfs_bcache_test PRIVATE src)
target_link_libraries(ntfs_bcache_test PRIVATE Threads::Threads)
add_test(NAME ntfs_bcache COMMAND ntfs_bcache_test)
add_executable(ntfs_index_bitmap_test tests/ntfs_index_bitmap_test.c)
add_dependencies(ntfs_index_bitmap_test prepare_libs)
target_compile_definitions(ntfs_index_bitmap_test PRIVATE HAVE_CONFIG_H=1)
target_include_directories(ntfs_index_bitmap_test PRIVATE "${N}" "${N}/include" "${N}/include/ntfs-3g")
target_link_libraries(ntfs_index_bitmap_test PRIVATE "${N}/libntfs-3g/.libs/libntfs-3g.a")
add_test(NAME ntfs_index_bitmap COMMAND ntfs_index_bitmap_test)
set_tests_properties(ntfs_index_bitmap PROPERTIES SKIP_RETURN_CODE 77)
add_executable(ntfs_hardlink_helper tests/ntfs_hardlink_helper.c)
add_dependencies(ntfs_hardlink_helper prepare_libs)
target_compile_definitions(ntfs_hardlink_helper PRIVATE HAVE_CONFIG_H=1)
target_include_directories(ntfs_hardlink_helper PRIVATE "${N}" "${N}/include" "${N}/include/ntfs-3g")
target_link_libraries(ntfs_hardlink_helper PRIVATE "${N}/libntfs-3g/.libs/libntfs-3g.a")
add_executable(ntfs_probe_fault_test tests/ntfs_probe_fault_test.c)
add_dependencies(ntfs_probe_fault_test prepare_libs)
target_compile_definitions(ntfs_probe_fault_test PRIVATE HAVE_CONFIG_H=1)
target_include_directories(ntfs_probe_fault_test PRIVATE src "${N}" "${N}/include" "${N}/include/ntfs-3g")
target_link_libraries(ntfs_probe_fault_test PRIVATE wt_ntfs "${N}/libntfs-3g/.libs/libntfs-3g.a" Threads::Threads)
add_test(NAME ntfs_probe_fault COMMAND ntfs_probe_fault_test)
add_executable(sipolicy_test tests/sipolicy_test.cpp src/sipolicy.cpp)
target_compile_definitions(sipolicy_test PRIVATE WINTOOL_SIPOLICY_CORE_ONLY=1)
target_include_directories(sipolicy_test PRIVATE src)
target_link_libraries(sipolicy_test PRIVATE wt_json)
add_test(NAME sipolicy_core COMMAND sipolicy_test)
add_executable(boot_diag_test tests/boot_diag_test.cpp
  src/boot_diag.cpp src/hive_edit.cpp src/hive_log.cpp src/file_security.cpp src/registry_action.cpp)
add_dependencies(boot_diag_test prepare_libs)
target_compile_definitions(boot_diag_test PRIVATE WINTOOL_BOOT_DIAG_CORE_ONLY=1)
target_include_directories(boot_diag_test PRIVATE src "${libs}/hivex/include")
target_link_libraries(boot_diag_test PRIVATE "${H}/lib/.libs/libhivex.a" wt_json Threads::Threads ZLIB::ZLIB)
add_test(NAME boot_diag COMMAND boot_diag_test)
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  add_test(NAME sipolicy_disks
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/sipolicy_disks_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME boot_diag_disks
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/boot_diag_disks_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME fs_get_no_empty_dest
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/fs_get_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME fs_clear_dirty
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/fs_clear_dirty_test.py" "$<TARGET_FILE:wintool>")
  # Skipped without wimlib-imagex.
  add_test(NAME root_attributes
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/root_attributes_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(root_attributes PROPERTIES SKIP_RETURN_CODE 77)
  # Skipped without the programs that make its disks.
  add_test(NAME disk_inspect
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/disk_inspect_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME disk_resize
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/disk_resize_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME stop
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/stop_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME part_table
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/part_table_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(disk_inspect disk_resize stop part_table PROPERTIES SKIP_RETURN_CODE 77)
  # Skipped without wimlib-imagex or openssl.
  add_test(NAME driver_pack
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/driver_pack_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME driver_pack_optional_manifest
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/driver_pack_optional_manifest_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME driver_write_rollback
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/driver_write_rollback_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME driver_replace_hardlink
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/driver_replace_hardlink_test.py" "$<TARGET_FILE:wintool>" "$<TARGET_FILE:ntfs_hardlink_helper>")
  add_test(NAME driver_remove_wof
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/driver_remove_wof_test.py" "$<TARGET_FILE:wintool>" "$<TARGET_FILE:ntfs_hardlink_helper>")
  set_tests_properties(driver_pack driver_pack_optional_manifest driver_write_rollback driver_replace_hardlink driver_remove_wof PROPERTIES SKIP_RETURN_CODE 77)
  add_test(NAME uup_api
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/uup_api_test.py" "$<TARGET_FILE:wintool>")
  # Skipped without root.
  add_test(NAME esp_permit
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/esp_permit_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(esp_permit PROPERTIES SKIP_RETURN_CODE 77)
  # Skipped without the tools that make its disks.
  add_test(NAME new_ids
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/new_ids_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(new_ids PROPERTIES SKIP_RETURN_CODE 77)
  # Skipped without the openssl command.
  add_test(NAME uup_links
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/uup_links_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(uup_links PROPERTIES SKIP_RETURN_CODE 77)
  # Skipped without openssl, wimlib-imagex and hivexsh.
  add_test(NAME uup_release
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/uup_release_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(uup_release PROPERTIES SKIP_RETURN_CODE 77)
  add_test(NAME errors
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/error_test.py" "$<TARGET_FILE:wintool>")
  add_test(NAME add_package_progress
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/add_package_progress_test.py" "$<TARGET_FILE:wintool>")
  # Skipped without root.
  add_test(NAME partition_nodes
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/partition_nodes_test.py" "$<TARGET_FILE:wintool>")
  # Skipped without root and ublk. It kills servers of block devices in use: run it in a virtual machine.
  add_test(NAME serve
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/serve_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(partition_nodes serve PROPERTIES SKIP_RETURN_CODE 77)
  # Skipped unless WINTOOL_TEST_ISO_DISK names a disk built from Microsoft's media.
  add_test(NAME feature_dcs
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/feature_dcs_test.py" "$<TARGET_FILE:wintool>")
  set_tests_properties(feature_dcs PROPERTIES SKIP_RETURN_CODE 77)
endif()
