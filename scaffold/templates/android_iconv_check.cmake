# Include this snippet in your Android CMakeLists.txt to enforce two critical
# cross-project invariants:
#   1. GNU libiconv MUST be linked (Android NDK Bionic iconv compiles cleanly
#      but lacks CP932 / Shift-JIS / GBK tables -> runtime mojibake / missing files).
#   2. Every native shared library MUST use 16 KiB ELF LOAD segment alignment
#      for Android 15+ devices.

function(gp_enforce_gnu_iconv ICONV_INCLUDE_DIR)
    if(NOT EXISTS "${ICONV_INCLUDE_DIR}/iconv.h")
        message(FATAL_ERROR "GNU libiconv iconv.h not found in ${ICONV_INCLUDE_DIR}")
    endif()
    file(READ "${ICONV_INCLUDE_DIR}/iconv.h" _GP_ICONV_H)
    string(FIND "${_GP_ICONV_H}" "_LIBICONV_VERSION" _GP_HAS_GNU_ICONV)
    if(_GP_HAS_GNU_ICONV EQUAL -1)
        message(FATAL_ERROR
            "Detected non-GNU iconv.h in ${ICONV_INCLUDE_DIR} (likely NDK Bionic). "
            "Bionic iconv lacks CP932/GBK; point ICONV_INCLUDE_DIR to GNU libiconv.")
    endif()
endfunction()

function(gp_enforce_16k_alignment TARGET_NAME)
    target_link_options(${TARGET_NAME} PRIVATE "-Wl,-z,max-page-size=16384")
endfunction()
