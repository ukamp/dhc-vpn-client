find_package(Qt6 REQUIRED COMPONENTS Core)

add_library(dhc-backend-config STATIC
    profiletemplates.cpp
    backendconfigurationmanager.cpp
    configurationfile.cpp
    windowsconfigstore.cpp
)
target_link_libraries(dhc-backend-config PUBLIC Qt6::Core PRIVATE advapi32)
target_include_directories(dhc-backend-config PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

option(SWAN_BUILD_BACKEND_CONFIG_CLI "Build the optional backend configuration CLI" ON)
if(SWAN_BUILD_BACKEND_CONFIG_CLI)
    add_executable(dhc-backend-template cli.cpp)
    target_link_libraries(dhc-backend-template PRIVATE dhc-backend-config advapi32 shell32 ole32 uuid msi)
    qt_add_resources(dhc-backend-template backend_catalog
        PREFIX "/"
        BASE "${PROJECT_SOURCE_DIR}"
        FILES "${PROJECT_SOURCE_DIR}/templates/fritzbox-6490/backend/settings.json"
    )
endif()

if(SWAN_BUILD_BACKEND_CONFIG_TESTS)
    find_package(Qt6 REQUIRED COMPONENTS Test)
    add_executable(backend-config-tests tests/backend-config-tests.cpp)
    set_target_properties(backend-config-tests PROPERTIES AUTOMOC ON)
    target_link_libraries(backend-config-tests PRIVATE dhc-backend-config Qt6::Test advapi32)
    target_compile_definitions(backend-config-tests PRIVATE TEMPLATE_SOURCE="${PROJECT_SOURCE_DIR}/templates")
    add_test(NAME backend-config-tests COMMAND backend-config-tests)
endif()
