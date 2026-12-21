cmake_minimum_required(VERSION 3.13)
cmake_policy(SET CMP0015 NEW)


# Project Definition
project(odhcpd LANGUAGES C)
option(NDP_TESTS_ONLY "Build standalone NDP tests without OpenWrt libraries" OFF)
# Pure NDP policy is shared by the daemon and portable host tests.
add_library(ndp-core STATIC
	src/ndp-ns.c
	src/ndp-flight.c
	src/ndp-repair.c
	src/ndp-path.c
	src/ndp-cache.c
	src/ndp-verify.c
)
if(NOT NDP_TESTS_ONLY OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
	target_sources(ndp-core PRIVATE src/ndp-route.c)
endif()
target_compile_features(ndp-core PUBLIC c_std_11)
target_compile_options(ndp-core PRIVATE -Os -Wall -Wextra -Werror -Wswitch-enum -Wmissing-declarations)

if(NDP_TESTS_ONLY)
	enable_testing()
	file(GLOB ndp_tests CONFIGURE_DEPENDS tests/*.c)
	if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
		list(APPEND ndp_tests "${CMAKE_CURRENT_SOURCE_DIR}/tests/linux/ndp-route.c")
	endif()
	foreach(source IN LISTS ndp_tests)
		get_filename_component(test_name "${source}" NAME_WE)
		add_executable(${test_name} "${source}")
		target_link_libraries(${test_name} PRIVATE ndp-core)
		target_compile_options(${test_name} PRIVATE -UNDEBUG -Wall -Wextra -Werror)
		add_test(NAME ${test_name} COMMAND ${test_name})
	endforeach()
	return()
endif()

add_executable(${PROJECT_NAME})
target_link_libraries(${PROJECT_NAME} PRIVATE ndp-core)
target_sources(${PROJECT_NAME} PRIVATE
	src/odhcpd.c
	src/config.c
	src/db.c
	src/dhcpv6.c
	src/dhcpv6-ia.c
	src/dhcpv6-pxe.c
	src/dhcpv6-reg.c
	src/ndp.c
	src/ndp-interface.c
	src/ndp-events.c
	src/ndp-write.c
	src/ndp-prime.c
	src/ndp-upstream.c
	src/ndp-discovery.c
	src/ndp-integrity.c
	src/ndp-compat.c
	src/ndp-dump.c
	src/netlink.c
	src/statefiles.c
	src/router.c
)


set_source_files_properties(src/ndp-dump.c src/ndp-integrity.c src/ndp-prime.c
	PROPERTIES COMPILE_OPTIONS -Wswitch-enum)

# Compiler Options
set_target_properties(${PROJECT_NAME} PROPERTIES C_STANDARD 11)
target_compile_definitions(${PROJECT_NAME} PRIVATE _GNU_SOURCE)
target_compile_options(${PROJECT_NAME} PRIVATE -g3)
target_compile_options(${PROJECT_NAME} PRIVATE -Os)
target_compile_options(${PROJECT_NAME} PRIVATE -Wall)
target_compile_options(${PROJECT_NAME} PRIVATE -Werror)
target_compile_options(${PROJECT_NAME} PRIVATE -Wextra)
target_compile_options(${PROJECT_NAME} PRIVATE -Werror=implicit-function-declaration)
target_compile_options(${PROJECT_NAME} PRIVATE -Wformat)
target_compile_options(${PROJECT_NAME} PRIVATE -Werror=format-security)
target_compile_options(${PROJECT_NAME} PRIVATE -Werror=format-nonliteral)
target_compile_options(${PROJECT_NAME} PRIVATE -Wimplicit-fallthrough=5)
target_compile_options(${PROJECT_NAME} PRIVATE -Wno-shadow=compatible-local)
target_compile_options(${PROJECT_NAME} PRIVATE -Wno-unused-parameter)
target_compile_options(${PROJECT_NAME} PRIVATE -Wmissing-declarations)
target_compile_options(${PROJECT_NAME} PRIVATE -Wshadow=local)


# Libraries
target_link_libraries(${PROJECT_NAME} PRIVATE resolv)

find_path(uci_include_dir uci.h)
target_include_directories(${PROJECT_NAME} PRIVATE ${uci_include_dir})
find_library(libuci uci)
target_link_libraries(${PROJECT_NAME} PRIVATE ${libuci})

find_path(ubox_include_dir uloop.h PATH_SUFFIXES libubox)
target_include_directories(${PROJECT_NAME} PRIVATE ${ubox_include_dir})
find_library(libubox ubox)
target_link_libraries(${PROJECT_NAME} PRIVATE ${libubox})

find_path(libnl-tiny_include_dir netlink-generic.h PATH_SUFFIXES libnl-tiny)
target_include_directories(${PROJECT_NAME} PRIVATE ${libnl-tiny_include_dir})
find_library(libnl nl-tiny)
target_link_libraries(${PROJECT_NAME} PRIVATE ${libnl})

find_path(json_include_dir json.h PATH_SUFFIXES json-c)
target_include_directories(${PROJECT_NAME} PRIVATE ${json_include_dir})
find_library(libjson json-c)
target_link_libraries(${PROJECT_NAME} PRIVATE ${libjson})


# Optional Features
if(${UBUS})
	target_compile_definitions(${PROJECT_NAME} PRIVATE WITH_UBUS)
	target_sources(${PROJECT_NAME} PRIVATE src/ubus.c)
	find_path(ubus_include_dir libubus.h)
	target_include_directories(${PROJECT_NAME} PRIVATE ${ubus_include_dir})
	find_library(libubus ubus)
	target_link_libraries(${PROJECT_NAME} PRIVATE ${libubus})
endif(${UBUS})

if(${DHCPV4_SUPPORT})
	target_compile_definitions(${PROJECT_NAME} PRIVATE DHCPV4_SUPPORT)
	target_sources(${PROJECT_NAME} PRIVATE src/dhcpv4.c)
endif(${DHCPV4_SUPPORT})


# Installation
install(TARGETS ${PROJECT_NAME} DESTINATION sbin/)


# Packaging Information
set(CPACK_PACKAGE_VERSION "1")
set(CPACK_PACKAGE_CONTACT "Steven Barth <steven@midlink.org>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "${PROJECT_NAME}")
set(CPACK_GENERATOR "DEB;RPM;STGZ")
set(CPACK_STRIP_FILES true)
set(CPACK_DEBIAN_PACKAGE_VERSION ${CPACK_PACKAGE_VERSION})
set(CPACK_PACKAGE_FILE_NAME "${PROJECT_NAME}_${CPACK_DEBIAN_PACKAGE_VERSION}")
include(CPack)
