LOCAL_PATH := $(call my-dir)

# AML headers and logger are fetched at a pinned upstream revision.
AML_SDK_ROOT ?= $(LOCAL_PATH)/external/AndroidModLoader/template_of_mod

include $(CLEAR_VARS)
LOCAL_CPP_EXTENSION := .cpp .cc

ifeq ($(TARGET_ARCH_ABI), armeabi-v7a)
    # ndk-build adds the platform's "lib" prefix and ".so" suffix.
    LOCAL_MODULE := AsiLoader
else ifeq ($(TARGET_ARCH_ABI), arm64-v8a)
    LOCAL_MODULE := AsiLoader64
else
    $(error Unsupported Android ABI: $(TARGET_ARCH_ABI))
endif

LOCAL_SRC_FILES := \
    src/aml_plugin.cpp \
    src/pe_image.cpp \
    src/pe_mapper.cpp \
    src/guest_api.cpp \
    src/guest_api_dispatch.cpp \
    src/win32_api.cpp \
    src/win32_teb.cpp \
    src/guest_runtime.cpp \
    src/pe_process.cpp \
    external/AndroidModLoader/template_of_mod/mod/logger.cpp

LOCAL_C_INCLUDES += $(LOCAL_PATH)/include $(AML_SDK_ROOT)
LOCAL_CXXFLAGS += -std=c++17 -O2 -Wall -Wextra -Werror=return-type -fvisibility=hidden
LOCAL_CPP_FEATURES += exceptions rtti
LOCAL_LDLIBS += -llog
include $(BUILD_SHARED_LIBRARY)
