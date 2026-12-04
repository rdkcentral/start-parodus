##########################################################################
# If not stated otherwise in this file or this component's Licenses.txt
# file the following copyright and licenses apply:
#
# Copyright 2019 RDK Management
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
##########################################################################
bin_PROGRAMS = parodusStart

AM_CFLAGS = -I$(top_srcdir)/source
AUTOMAKE_OPTIONS = subdir-objects

hardware_platform = i686-linux-gnu
AM_LDFLAGS =  -lpthread

if DEVICE_GATEWAY
AM_LDFLAGS += -lz -lccsp_common

if CCSP_ARCH_MIPS
AM_LDFLAGS += -llmapi
endif
endif

parodusStart_SOURCES = start_parodus.c start_parodus.h
if DEVICE_GATEWAY
parodusStart_SOURCES += rdkb/rdkb_imp.c rdkb/rdkb_imp.h
AM_CFLAGS += -DDEVICE_GATEWAY
endif

if DEVICE_VIDEO
parodusStart_SOURCES += rdkv/rdkv_imp.c rdkv/rdkv_imp.h
AM_CFLAGS += -DDEVICE_VIDEO
AM_LDFLAGS += -lcjson -lrfcapi -lrdkloggers

if IS_LIBRDKCERTSEL_ENABLED
AM_CFLAGS += $(LIBRDKCERTSEL_FLAG)
endif

if IS_LIBRDKCONFIG_ENABLED
AM_CFLAGS += $(LIBRDKCONFIG_FLAG)
AM_LDFLAGS += -lRdkCertSelector -L$(PKG_CONFIG_SYSROOT_DIR)/usr/lib64 -lrdkconfig
endif
endif

if CCSP_ARCH_ARM
parodusStart_CPPFLAGS = -D_ANSC_LINUX -D_ANSC_USER 
parodusStart_LDFLAGS =  -lhal_platform
endif

if CCSP_ARCH_ARM
parodusStart_LDFLAGS += -lhal_platform
endif

if CCSP_ARCH_MIPS
parodusStart_LDFLAGS = -lhal_pon
endif

parodusStart_LDADD=$(EXTRA_DEPENDENCIES)


