cmake_minimum_required(VERSION 3.16)
project(sshmanager VERSION 2.5.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

function(sshmanager_enable_warnings target)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
endfunction()

add_library(sshmanager_support STATIC
    src/common.cpp
    src/process.cpp
)
target_include_directories(sshmanager_support PUBLIC include)
sshmanager_enable_warnings(sshmanager_support)

add_executable(sshmanager
    src/main.cpp
    src/system_info.cpp
    src/user_manager.cpp
    src/sshd_manager.cpp
    src/service_manager.cpp
    src/dnstt_manager.cpp
    src/openvpn_manager.cpp
    src/stunnel_manager.cpp
    src/badvpn_manager.cpp
    src/backup_manager.cpp
    src/tui.cpp
)
target_include_directories(sshmanager PRIVATE include)
target_link_libraries(sshmanager PRIVATE sshmanager_support)
target_compile_definitions(sshmanager PRIVATE SSHMANAGER_VERSION="${PROJECT_VERSION}")
sshmanager_enable_warnings(sshmanager)

include(CTest)
if(BUILD_TESTING)
    function(sshmanager_add_test name source implementation)
        add_executable(${name} ${source} ${implementation})
        target_include_directories(${name} PRIVATE include)
        target_link_libraries(${name} PRIVATE sshmanager_support)
        target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic -Wshadow -UNDEBUG)
        add_test(NAME ${name} COMMAND ${name})
    endfunction()

    sshmanager_add_test(dnstt_manager_test tests/dnstt_manager_test.cpp src/dnstt_manager.cpp)
    sshmanager_add_test(openvpn_manager_test tests/openvpn_manager_test.cpp src/openvpn_manager.cpp)
    sshmanager_add_test(stunnel_manager_test tests/stunnel_manager_test.cpp src/stunnel_manager.cpp)
    sshmanager_add_test(badvpn_manager_test tests/badvpn_manager_test.cpp src/badvpn_manager.cpp)
    sshmanager_add_test(user_manager_test tests/user_manager_test.cpp src/user_manager.cpp)
    sshmanager_add_test(sshd_manager_test tests/sshd_manager_test.cpp src/sshd_manager.cpp)
    sshmanager_add_test(system_info_test tests/system_info_test.cpp src/system_info.cpp)
    sshmanager_add_test(backup_manager_test tests/backup_manager_test.cpp src/backup_manager.cpp)

    add_executable(common_test tests/common_test.cpp)
    target_link_libraries(common_test PRIVATE sshmanager_support)
    target_compile_options(common_test PRIVATE -Wall -Wextra -Wpedantic -Wshadow -UNDEBUG)
    add_test(NAME common_test COMMAND common_test)

    add_executable(process_test tests/process_test.cpp)
    target_link_libraries(process_test PRIVATE sshmanager_support)
    target_compile_options(process_test PRIVATE -Wall -Wextra -Wpedantic -Wshadow -UNDEBUG)
    add_test(NAME process_test COMMAND process_test)
endif()

include(GNUInstallDirs)
install(TARGETS sshmanager RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
