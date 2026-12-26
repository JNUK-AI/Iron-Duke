cmake_minimum_required(VERSION 3.24)
project(ironduke LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

enable_testing()
find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
find_package(GTest REQUIRED)

add_library(ironduke INTERFACE)
target_include_directories(ironduke INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/include")

add_executable(ironduke_phase001_tests tests/host/TestPhase001Disk.cpp)
target_link_libraries(ironduke_phase001_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase001_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase001_disk COMMAND ironduke_phase001_tests)

add_executable(ironduke_phase002_tests tests/host/TestPhase002Security.cpp)
target_link_libraries(ironduke_phase002_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase002_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase002_security COMMAND ironduke_phase002_tests)

add_executable(ironduke_phase003_tests tests/host/TestPhase003Raid.cpp)
target_link_libraries(ironduke_phase003_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase003_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase003_raid COMMAND ironduke_phase003_tests)

add_executable(ironduke_phase004_tests tests/host/TestPhase004Cow.cpp)
target_link_libraries(ironduke_phase004_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase004_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase004_cow COMMAND ironduke_phase004_tests)

add_executable(ironduke_phase005_tests tests/host/TestPhase005Posix.cpp)
target_link_libraries(ironduke_phase005_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase005_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase005_posix COMMAND ironduke_phase005_tests)

add_executable(ironduke_stream_error_translation_tests tests/host/TestStreamErrorTranslation.cpp)
target_link_libraries(ironduke_stream_error_translation_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_stream_error_translation_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_stream_error_translation COMMAND ironduke_stream_error_translation_tests)

add_executable(ironduke_stream_rollback_tests tests/host/TestStreamRollbackAtomicity.cpp)
target_link_libraries(ironduke_stream_rollback_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_stream_rollback_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME resilience_stream_rollback COMMAND ironduke_stream_rollback_tests)

add_executable(ironduke_stream_inline_promotion_tests tests/host/TestStreamInlinePromotion.cpp)
target_link_libraries(ironduke_stream_inline_promotion_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_stream_inline_promotion_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_stream_inline_promotion COMMAND ironduke_stream_inline_promotion_tests)

add_executable(ironduke_stream_resources_tests tests/host/TestStreamResourceAccounting.cpp)
target_link_libraries(ironduke_stream_resources_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_stream_resources_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_stream_resources COMMAND ironduke_stream_resources_tests)

add_executable(ironduke_phase006_tests tests/host/TestPhase006Boot.cpp)
target_link_libraries(ironduke_phase006_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase006_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase006_boot COMMAND ironduke_phase006_tests)

add_executable(ironduke_phase007_tests tests/host/TestPhase007Access.cpp)
target_link_libraries(ironduke_phase007_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase007_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase007_access COMMAND ironduke_phase007_tests)

add_executable(ironduke_phase008_tests tests/host/TestPhase008Cas.cpp)
target_link_libraries(ironduke_phase008_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase008_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase008_cas COMMAND ironduke_phase008_tests)

add_executable(ironduke_phase009_tests tests/host/TestPhase009Workspace.cpp)
target_link_libraries(ironduke_phase009_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase009_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase009_workspace COMMAND ironduke_phase009_tests)

add_executable(ironduke_phase010_tests tests/host/TestPhase010Meta.cpp)
target_link_libraries(ironduke_phase010_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase010_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase010_meta COMMAND ironduke_phase010_tests)

add_executable(ironduke_phase011_tests tests/host/TestPhase011Ipc.cpp)
target_link_libraries(ironduke_phase011_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase011_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase011_ipc COMMAND ironduke_phase011_tests)

add_executable(ironduke_phase012_tests tests/host/TestPhase012Cli.cpp)
target_link_libraries(ironduke_phase012_tests PRIVATE ironduke GTest::gtest GTest::gtest_main)
target_compile_options(ironduke_phase012_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
add_test(NAME unit_phase012_cli COMMAND ironduke_phase012_tests)

add_executable(irondukectl src/irondukectl/main.cpp)
target_link_libraries(irondukectl PRIVATE ironduke)
target_compile_options(irondukectl PRIVATE -Wall -Wextra -Wpedantic -Werror)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/Doxyfile.in"
    "${CMAKE_CURRENT_BINARY_DIR}/Doxyfile"
    @ONLY
)

include("${CMAKE_CURRENT_SOURCE_DIR}/tools/vanguard/cmake/VanguardGates.cmake")
vanguard_register_gates(
    VANGUARD_DIR "${CMAKE_CURRENT_SOURCE_DIR}/tools/vanguard"
    CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/vanguard.toml"
    ENABLE_DAG
    ENABLE_TEST_MATRIX
    ENABLE_COMMIT_REPORT
    ENABLE_CODE_STANDARDS
)
