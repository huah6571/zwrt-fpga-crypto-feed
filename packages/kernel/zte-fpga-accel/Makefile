# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=zte-fpga-accel
PKG_VERSION:=2.3.2
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define KernelPackage/zte-fpga-accel
  SUBMENU:=Network Devices
  TITLE:=ZTE ZX279132 Artix-7 XC7A100T Zero-Copy AEAD Accelerator (/dev/zte-fpga-crypto)
  DEPENDS:=@TARGET_zte_zx279132 +kmod-nnp
  FILES:=$(PKG_BUILD_DIR)/zte-fpga-accel.ko
  AUTOLOAD:=$(call AutoLoad,35,zte-fpga-accel,1)
endef

define KernelPackage/zte-fpga-accel/description
  Standalone out-of-tree kernel module providing the 1 MiB zero-copy mmap
  Arena, 40-slot sliding window, 16-slot hardware OOO burst & async ioctl
  fastpath (/dev/zte-fpga-crypto) for Artix-7 XC7A100T on ZX279132 boards
  (G7615v1 / G100 / G7615A / G301 / HX5-FM1Pro). Binds strictly through nnp.ko exported nnp_fpga_ext.h
  RCU callbacks without embedding driver code inside package/kernel/nnp/src/.
endef

include $(INCLUDE_DIR)/kernel-defaults.mk

PKG_FILE_DEPENDS:=$(CURDIR)/src

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
	if [ ! -f "$(STAGING_DIR)/usr/include/zte/nnp_fpga_ext.h" ] && \
	   [ -f "$(TOPDIR)/package/kernel/nnp/src/nnp_fpga_ext.h" ]; then \
		mkdir -p $(PKG_BUILD_DIR)/include/zte; \
		$(CP) $(TOPDIR)/package/kernel/nnp/src/nnp_fpga_ext.h \
			$(PKG_BUILD_DIR)/include/zte/; \
	fi
endef

define Build/Compile
	$(KERNEL_MAKE) \
		M="$(PKG_BUILD_DIR)" \
		ZTE_NPU_INC="$(STAGING_DIR)/usr/include" \
		$(if $(wildcard $(PKG_SYMVERS_DIR)/nnp.symvers),KBUILD_EXTRA_SYMBOLS="$(PKG_SYMVERS_DIR)/nnp.symvers",$(if $(wildcard $(STAGING_DIR)/usr/share/nnp/Module.symvers),KBUILD_EXTRA_SYMBOLS="$(STAGING_DIR)/usr/share/nnp/Module.symvers")) \
		modules
endef

$(eval $(call KernelPackage,zte-fpga-accel))
