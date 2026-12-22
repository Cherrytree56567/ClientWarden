include(cmake/versioning.cmake)

function(buildUI _target)
    set(APP_TYPE "desktop")

    configure_file(
        src/platforms/macos/UI/Clientwarden/CMake.swift.in
        ${CMAKE_BINARY_DIR}/generated/CMake.swift
        @ONLY
    )

    add_library(ClientwardenAutoFill MODULE
        ${CMAKE_BINARY_DIR}/generated/CMake.swift
        src/platforms/macos/ClientwardenAutofill/CredentialProviderViewController.swift
    )

    set_target_properties(ClientwardenAutoFill PROPERTIES
        BUNDLE TRUE
        XCODE_ATTRIBUTE_PRODUCT_NAME "ClientwardenAutoFill"
        XCODE_ATTRIBUTE_WRAPPER_EXTENSION "appex"
        XCODE_ATTRIBUTE_PRODUCT_TYPE "com.apple.product-type.app-extension"
        XCODE_ATTRIBUTE_SWIFT_VERSION "5.0"
        XCODE_ATTRIBUTE_SDKROOT "macosx"
        XCODE_ATTRIBUTE_MACOSX_DEPLOYMENT_TARGET "14.0"
        XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS "${CMAKE_SOURCE_DIR}/src/platforms/macos/ClientwardenAutofill/ClientwardenAutofill.entitlements"
        MACOSX_BUNDLE_INFO_PLIST "${CMAKE_SOURCE_DIR}/src/platforms/macos/ClientwardenAutofill/Info.plist"
    )

    add_dependencies(${_target} ClientwardenAutoFill)

    file(GLOB SwiftUI CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/platforms/macos/ui/Clientwarden/*.swift"
        ${CMAKE_BINARY_DIR}/generated/CMake.swift
    )

    set(SwiftUIAssets
        src/platforms/macos/ui/Clientwarden/Assets.xcassets
        src/platforms/macos/ui/Clientwarden/Resources/MacOSIcon.icon
        clientwarden/clientgen.txt
    )

    set_source_files_properties(${SwiftUIAssets} PROPERTIES
        MACOSX_PACKAGE_LOCATION Resources
    )

    file(GLOB MAC_FILES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/platforms/macos/storage/*.mm"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/platforms/macos/clipboard/*.mm"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/platforms/macos/ui_bridge/*.mm"
    )
    
    target_sources(${_target} PRIVATE ${MAC_FILES} ${SwiftUI} ${SwiftUIAssets} ${ICON_FILE})
    target_include_directories(${_target} PRIVATE src/platforms/macos)
    target_link_libraries(${_target} PRIVATE "-framework Cocoa")
    target_compile_definitions(${_target} PRIVATE MSGPACK_DISABLE_LEGACY_NIL NON_XCODE_BUILD BW_CLIENT=ClientType::Desktop BW_DEVICE_TYPE=DeviceType::MacOsDesktop "BW_DEVICE_NAME=\"Mac OS\"")
    set_target_properties(${_target} PROPERTIES
        MACOSX_BUNDLE_GUI_IDENTIFIER ${CW_IDENTIFIER}
        MACOSX_BUNDLE_BUNDLE_VERSION "${CW_BUILD_STRING}"
        MACOSX_BUNDLE_SHORT_VERSION_STRING "${CW_BUILD_STRING}"
        MACOSX_BUNDLE_INFO_PLIST "${CMAKE_SOURCE_DIR}/src/platforms/macos/Info.plist"
        #XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS "${CMAKE_SOURCE_DIR}/src/platforms/macos/Clientwarden.entitlements"
        XCODE_ATTRIBUTE_SWIFT_OBJC_BRIDGING_HEADER "${CMAKE_SOURCE_DIR}/src/platforms/macos/bridge.h"
        XCODE_ATTRIBUTE_ASSETCATALOG_COMPILER_APPICON_NAME "MacOSIcon"
        XCODE_EMBED_APP_EXTENSIONS ClientwardenAutoFill
    )
endfunction()