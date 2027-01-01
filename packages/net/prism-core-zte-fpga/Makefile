# SPDX-License-Identifier: GPL-3.0-or-later
include $(TOPDIR)/rules.mk

PKG_NAME:=prism-core-zte-fpga
PKG_VERSION:=2.2.0
PKG_RELEASE:=2
PKG_LICENSE:=GPL-3.0-or-later

STRIP:=:
RSTRIP:=:

include $(INCLUDE_DIR)/package.mk

RELEASE_URL:=https://github.com/huah6571/zwrt-fpga-crypto-feed/releases/download/v$(PKG_VERSION)

define Download/mihomo-fpga
  FILE:=mihomo-linux-arm64-v$(PKG_VERSION).gz
  URL:=$(RELEASE_URL)
  URL_FILE:=mihomo-linux-arm64.gz
  HASH:=c334cb5be3f57e8d79f252e8f916518ecf4d0dc1112d4d2a2ec0b0d98f1868a4
endef

define Download/singbox-fpga
  FILE:=sing-box-linux-arm64-v$(PKG_VERSION).gz
  URL:=$(RELEASE_URL)
  URL_FILE:=sing-box-linux-arm64.gz
  HASH:=93f1f944d159400f920b95325202a2b51acb91d1141177f3f354032726db000e
endef

define Package/prism-core-mihomo-fpga
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Mihomo ARM64 Core with ZTE BTTL SEC & Artix-7 FPGA Offload
  DEPENDS:=@TARGET_zte @(aarch64) +zte-fpga-crypto
  CONFLICTS:=mihomo prism-core-mihomo
endef

define Package/prism-core-mihomo-fpga/description
  Statically linked Linux ARM64 Mihomo proxy core integrating ZTE BTTL SEC
  and ZX279132 Artix-7 XC7A100T FPGA 125 MHz Mode B AEAD hardware acceleration
  (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305). Works drop-in with unmodified
  upstream luci-app-prism (defaults to auto dual-engine offload).
endef

define Package/prism-core-singbox-fpga
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=sing-box ARM64 Slim Core with ZTE BTTL SEC & Artix-7 FPGA Offload
  DEPENDS:=@TARGET_zte @(aarch64) +zte-fpga-crypto
  CONFLICTS:=sing-box sing-box-tiny prism-core-singbox
endef

define Package/prism-core-singbox-fpga/description
  Statically linked Linux ARM64 sing-box slim proxy core integrating ZTE
  BTTL SEC and ZX279132 Artix-7 XC7A100T FPGA 125 MHz Mode B AEAD hardware
  acceleration (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305). Works drop-in
  with unmodified upstream luci-app-prism (defaults to auto dual-engine offload).
endef

ifneq ($(CONFIG_PACKAGE_prism-core-mihomo-fpga),)
  $(eval $(call Download,mihomo-fpga))
endif
ifneq ($(CONFIG_PACKAGE_prism-core-singbox-fpga),)
  $(eval $(call Download,singbox-fpga))
endif

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	$(if $(CONFIG_PACKAGE_prism-core-mihomo-fpga), \
		gzip -dc $(DL_DIR)/mihomo-linux-arm64-v$(PKG_VERSION).gz > $(PKG_BUILD_DIR)/mihomo && \
		chmod 0755 $(PKG_BUILD_DIR)/mihomo)
	$(if $(CONFIG_PACKAGE_prism-core-singbox-fpga), \
		gzip -dc $(DL_DIR)/sing-box-linux-arm64-v$(PKG_VERSION).gz > $(PKG_BUILD_DIR)/sing-box && \
		chmod 0755 $(PKG_BUILD_DIR)/sing-box)
endef

define Package/prism-core-mihomo-fpga/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mihomo $(1)/usr/bin/mihomo
endef

define Package/prism-core-singbox-fpga/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/sing-box $(1)/usr/bin/sing-box
endef

$(eval $(call BuildPackage,prism-core-mihomo-fpga))
$(eval $(call BuildPackage,prism-core-singbox-fpga))
