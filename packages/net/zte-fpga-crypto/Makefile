# SPDX-License-Identifier: MIT
include $(TOPDIR)/rules.mk

PKG_NAME:=zte-fpga-crypto
PKG_VERSION:=2.3.2
PKG_RELEASE:=1
PKG_LICENSE:=MIT

PKG_FILE_DEPENDS:=$(CURDIR)/src $(CURDIR)/files $(CURDIR)/../../../firmware

include $(INCLUDE_DIR)/package.mk

define Package/zte-fpga-crypto
  SECTION:=zte
  CATEGORY:=ZTE
  TITLE:=ZX279132 Artix-7 XC7A100T Dual-Mode AEAD Crypto Accelerator
  DEPENDS:=@TARGET_zte_zx279132 +kmod-zte-zx279132-fpga +kmod-nnp +kmod-zte-fpga-accel +ip-full +nftables-json
endef

define Package/zte-fpga-crypto/description
  Open-source dual-mode hardware AEAD accelerator (AES-128-GCM, AES-256-GCM,
  ChaCha20-Poly1305) for ZX279132 boards with an Artix-7 XC7A100T FPGA
  (G7615v1 / G100 / G7615A / G301 / ZTE & CMDC HX5-FM1Pro) over 2500BASE-X XMAC0 (fpga0): Mode A 4-VLAN
  NPU hardware tunnel offload and Mode B 125 MHz 16-slot OOO batched AEAD
  coprocessor. Opt-in package preserving upstream FTTR OLT defaults when
  uninstalled.
endef

define Package/zte-fpga-crypto/conffiles
/etc/config/zte_fpga
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	(cd $(CURDIR)/../../../firmware && sha256sum -c SHA256SUMS)
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) $(TARGET_LDFLAGS) \
		-std=gnu11 -Wall -Wextra -Werror -O2 \
		-o $(PKG_BUILD_DIR)/fpgactl $(PKG_BUILD_DIR)/fpgactl.c
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) $(TARGET_LDFLAGS) \
		-std=gnu11 -Wall -Wextra -Werror -O2 \
		-o $(PKG_BUILD_DIR)/fpga-load $(PKG_BUILD_DIR)/fpga-load.c
endef

define Package/zte-fpga-crypto/install
	$(INSTALL_DIR) $(1)/lib/firmware/zte
	$(INSTALL_DATA) $(CURDIR)/../../../firmware/g7615_m4_dual.bin $(1)/lib/firmware/zte/g7615_m4_dual.bin
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/fpgactl $(1)/usr/sbin/fpgactl
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/fpga-load $(1)/usr/sbin/fpga-load
	$(INSTALL_DIR) $(1)/usr/libexec/zte-fpga-crypto
	$(INSTALL_BIN) ./files/modea-npu-setup.sh $(1)/usr/libexec/zte-fpga-crypto/modea-npu-setup.sh
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/zte_fpga.config $(1)/etc/config/zte_fpga
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/zte-fpga-crypto.init $(1)/etc/init.d/zte-fpga-crypto
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/95-zte-fpga-crypto $(1)/etc/uci-defaults/95-zte-fpga-crypto
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/95-zte-fpga-modea.hotplug $(1)/etc/hotplug.d/iface/95-zte-fpga-modea
endef

define Package/zte-fpga-crypto/postinst
#!/bin/sh
ROOT="$${IPKG_INSTROOT}"
for rf in "$${ROOT}/etc/apk/repositories" "$${ROOT}"/etc/apk/repositories.d/*; do
	[ -f "$$rf" ] || continue
	sed -i '/\/zte_fpga\/packages\.adb/d' "$$rf" 2>/dev/null || true
done
for f in "$${ROOT}/etc/modules.d/30-nnp" "$${ROOT}/etc/modules-boot.d/30-nnp"; do
	[ -f "$$f" ] || continue
	if ! grep -q 'companion_fttr_enable=' "$$f" 2>/dev/null; then
		sed -i 's/^nnp\([[:space:]].*\)\?$$/& companion_fttr_enable=0/' "$$f" 2>/dev/null || true
	fi
done
exit 0
endef

define Package/zte-fpga-crypto/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
for f in /etc/modules.d/30-nnp /etc/modules-boot.d/30-nnp; do
	[ -f "$$f" ] || continue
	sed -i 's/[[:space:]]*companion_fttr_enable=0//g' "$$f" 2>/dev/null || true
done
exit 0
endef

$(eval $(call BuildPackage,zte-fpga-crypto))
