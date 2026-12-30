# SPDX-License-Identifier: GPL-2.0-only
# Based on dl12345/mwan3's OpenWrt recipe (Copyright 2006-2014 OpenWrt.org).
include $(TOPDIR)/rules.mk

PKG_NAME:=r3g-mwan3
PKG_VERSION:=3.6.12
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_SOURCE_VERSION:=cdd4fc56f4de9ccf56d40d6dc04a5b6a4e5a0ae6
PKG_SOURCE_URL:=https://codeload.github.com/dl12345/mwan3/tar.gz
PKG_SOURCE_URL_FILE:=$(PKG_SOURCE_VERSION)
PKG_SOURCE:=mwan3-$(PKG_SOURCE_VERSION).tar.gz
PKG_HASH:=e0367e077ae3160974d48131b0e5a2586fcf1ed8c5135b314c01972e52d61a96
PKG_BUILD_DIR:=$(BUILD_DIR)/mwan3-$(PKG_SOURCE_VERSION)
PKG_CONFIG_DEPENDS:=CONFIG_IPV6

include $(INCLUDE_DIR)/package.mk

# Keep the upstream ip-full dependency for the VenCI routing profile.
define Package/r3g-mwan3
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=VenCI multi-WAN routing and tracking (nftables)
  URL:=https://github.com/dl12345/mwan3
  CONFLICTS:=mwan3
  DEPENDS:=+ip-full +libnetfilter-conntrack +libmnl +libnfnetlink \
           +kmod-nft-core +kmod-nft-fib +kmod-nft-nat +nftables-json \
           +flock +jshn +jsonfilter +netifd +procd +ubus +uci \
           +ucode +ucode-mod-rtnl +ucode-mod-uloop +ucode-mod-uci \
           +ucode-mod-ubus +ucode-mod-fs +ucode-mod-socket +ucode-mod-log
endef

define Package/r3g-mwan3/description
  Standalone mwan3 service with nftables policy routing and interface tracking.
  Requires an explicit global enable and at least one enabled interface.
endef

define Package/r3g-mwan3/conffiles
/etc/config/mwan3
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) $(FPIC) -shared \
		$(if $(CONFIG_IPV6),-DCONFIG_IPV6) \
		-o $(PKG_BUILD_DIR)/libwrap_mwan3_sockopt.so.1.0 \
		$(PKG_BUILD_DIR)/src/sockopt_wrap.c $(TARGET_LDFLAGS) -ldl
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) \
		-o $(PKG_BUILD_DIR)/mwan3ct $(PKG_BUILD_DIR)/src/mwan3ct.c \
		$(TARGET_LDFLAGS) -lnetfilter_conntrack -lmnl -lnfnetlink
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) \
		-o $(PKG_BUILD_DIR)/mwan3ipcheck $(PKG_BUILD_DIR)/src/mwan3ipcheck.c \
		$(TARGET_LDFLAGS)
endef

define Package/r3g-mwan3/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/iface
	$(INSTALL_CONF) ./files/etc/config/mwan3 $(1)/etc/config/mwan3
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/files/etc/init.d/mwan3 $(1)/etc/init.d/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/files/etc/hotplug.d/iface/25-mwan3 $(1)/etc/hotplug.d/iface/
	$(INSTALL_DIR) $(1)/lib/mwan3 $(1)/usr/share/ucode/mwan3
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/files/lib/mwan3/common.sh \
		$(PKG_BUILD_DIR)/files/lib/mwan3/mwan3.sh \
		$(PKG_BUILD_DIR)/files/lib/mwan3/mwan3-skeleton.nft $(1)/lib/mwan3/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/files/lib/mwan3/*.uc $(1)/lib/mwan3/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/files/usr/share/ucode/mwan3/common.uc $(1)/usr/share/ucode/mwan3/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/libwrap_mwan3_sockopt.so.1.0 $(1)/lib/mwan3/
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/files/usr/sbin/mwan3 \
		$(PKG_BUILD_DIR)/files/usr/sbin/mwan3track \
		$(PKG_BUILD_DIR)/files/usr/sbin/mwan3rtmon \
		$(PKG_BUILD_DIR)/mwan3ct $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mwan3ipcheck $(1)/usr/bin/
endef

$(eval $(call BuildPackage,r3g-mwan3))
