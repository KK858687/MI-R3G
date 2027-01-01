# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=r3g-ui
PKG_VERSION:=0.1.0
PKG_RELEASE:=6
PKG_LICENSE:=GPL-2.0-only
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKG_BUILD_PARALLEL:=1
PKG_ASLR_PIE_REGULAR:=1

include $(INCLUDE_DIR)/package.mk

define Package/r3g-ui
  SECTION:=admin
  CATEGORY:=Administration
  TITLE:=R3G Lite native management interface (without LuCI)
  DEPENDS:=+uhttpd +libustream-openssl +openssl-util +libuci +libjson-c +ubus +uci \
           +netifd +swconfig +dnsmasq +firewall4 +odhcpd-ipv6only +procd \
           +ddns-scripts +ddns-scripts-services +ddns-scripts-cloudflare +ddns-scripts-dnspod \
           +smartdns +curl +ca-bundle +miniupnpd-nftables \
           +jsonfilter +resolveip +ip-full +coreutils-stat +r3g-mwan3 +frpc +frps +pptpd +xl2tpd \
           +ppp +ppp-mod-pptp +ppp-mod-pppol2tp +wireguard-tools +kmod-wireguard \
           +kmod-nft-xfrm +kmod-crypto-gcm +kmod-crypto-seqiv \
           +strongswan +strongswan-charon +strongswan-swanctl +strongswan-mod-openssl \
           +strongswan-mod-vici +strongswan-mod-kdf +strongswan-mod-random \
           +strongswan-mod-kernel-netlink +strongswan-mod-socket-default
endef

define Package/r3g-ui/description
  Original Tomato-inspired static interface with a small C CGI backend,
  HTTPS-only LAN management and explicit direct UCI/service configuration apply.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) \
		-std=c99 -Wall -Wextra -Wformat=2 -Wshadow \
		-ffunction-sections -fdata-sections -fstack-protector-strong \
		-o $(PKG_BUILD_DIR)/r3g-api $(PKG_BUILD_DIR)/*.c \
		$(TARGET_LDFLAGS) -Wl,--gc-sections,-z,relro,-z,now \
		-luci -ljson-c -lcrypt
endef

define Package/r3g-ui/install
	$(INSTALL_DIR) $(1)/www/cgi-bin $(1)/www/assets
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/r3g-api $(1)/www/cgi-bin/r3g-api
	$(INSTALL_DATA) ./files/www/index.html $(1)/www/index.html
	$(INSTALL_DATA) ./files/www/assets/* $(1)/www/assets/
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/uci-defaults $(1)/etc/r3g-ui
	ln -s /www/cgi-bin/r3g-api $(1)/usr/sbin/r3g-api
	$(INSTALL_BIN) ./files/etc/init.d/r3g-ui $(1)/etc/init.d/r3g-ui
	$(INSTALL_BIN) ./files/etc/init.d/r3g-vpn $(1)/etc/init.d/r3g-vpn
	$(INSTALL_DIR) $(1)/usr/libexec/r3g-vpn
	$(INSTALL_BIN) ./files/usr/libexec/r3g-vpn/* $(1)/usr/libexec/r3g-vpn/
	$(INSTALL_DIR) $(1)/lib/preinit
	$(INSTALL_DATA) ./files/lib/preinit/99_20_r3g_ntp $(1)/lib/preinit/99_20_r3g_ntp
	$(INSTALL_BIN) ./files/etc/uci-defaults/94-r3g-ntp $(1)/etc/uci-defaults/94-r3g-ntp
	$(INSTALL_BIN) ./files/etc/uci-defaults/95-r3g-ui $(1)/etc/uci-defaults/95-r3g-ui
	$(INSTALL_BIN) ./files/etc/uci-defaults/96-r3g-dns $(1)/etc/uci-defaults/96-r3g-dns
	# procd snapshots S* before S10 runs UCI defaults; 96's enable is too late
	# for that snapshot. Preinstall rc.common's standard relative S19 links.
	$(INSTALL_DIR) $(1)/etc/rc.d
	ln -sf ../init.d/r3g-ui $(1)/etc/rc.d/S18r3g-ui
	ln -sf ../init.d/dnsmasq $(1)/etc/rc.d/S19dnsmasq
	ln -sf ../init.d/smartdns $(1)/etc/rc.d/S19smartdns
	$(INSTALL_BIN) ./files/etc/uci-defaults/97-r3g-ui-cgi-timeout-v1 $(1)/etc/uci-defaults/97-r3g-ui-cgi-timeout-v1
	$(INSTALL_BIN) ./files/etc/uci-defaults/98-r3g-pppoe-redial $(1)/etc/uci-defaults/98-r3g-pppoe-redial
	$(INSTALL_BIN) ./files/etc/uci-defaults/99-r3g-vpn $(1)/etc/uci-defaults/99-r3g-vpn
	$(INSTALL_DATA) ./files/etc/r3g-ui/headers.json $(1)/etc/r3g-ui/headers.json
	$(INSTALL_DATA) ./files/etc/r3g-ui/miniupnpd25.* $(1)/etc/r3g-ui/
	$(INSTALL_BIN) ./files/usr/sbin/r3g-cert-info $(1)/usr/sbin/r3g-cert-info
	$(INSTALL_BIN) ./files/usr/sbin/r3g-dns-filter $(1)/usr/sbin/r3g-dns-filter
	$(INSTALL_BIN) ./files/usr/sbin/r3g-dns-intercept $(1)/usr/sbin/r3g-dns-intercept
	# Overwrite old outlet executables on upgrade with denial/no-op tombstones.
	# The fixed SmartDNS init owns standard procd reloads; no outlet ABI is shipped.
	$(INSTALL_BIN) ./files/usr/sbin/r3g-dns-outlet $(1)/usr/sbin/r3g-dns-outlet
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface $(1)/usr/share/r3g-ui
	$(INSTALL_BIN) ./files/etc/hotplug.d/iface/40-r3g-dns-outlet $(1)/etc/hotplug.d/iface/40-r3g-dns-outlet
	$(INSTALL_BIN) ./files/usr/sbin/r3g-pppoe-redial $(1)/usr/sbin/r3g-pppoe-redial
	$(INSTALL_BIN) ./files/usr/sbin/r3g-ddns-update $(1)/usr/sbin/r3g-ddns-update
	$(INSTALL_BIN) ./files/usr/sbin/r3g-upnp-timer $(1)/usr/sbin/r3g-upnp-timer
	$(INSTALL_DIR) $(1)/etc/nftables.d
	$(INSTALL_DATA) ./files/etc/nftables.d/40-r3g-dns-intercept.nft $(1)/etc/nftables.d/
	$(INSTALL_DIR) $(1)/usr/share/firewall4/templates $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/usr/share/firewall4/templates/r3g-nat.uc $(1)/usr/share/firewall4/templates/
	$(INSTALL_DATA) ./files/usr/share/firewall4/templates/r3g-schedule.uc $(1)/usr/share/firewall4/templates/
	$(INSTALL_DATA) ./files/usr/share/firewall4/templates/r3g-connection-limit.uc $(1)/usr/share/firewall4/templates/
	$(INSTALL_DATA) ./files/usr/share/firewall4/templates/r3g-mac-access.uc $(1)/usr/share/firewall4/templates/
	$(INSTALL_DATA) ./files/usr/share/firewall4/templates/r3g-vpn.uc $(1)/usr/share/firewall4/templates/
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/r3g-ui $(1)/lib/upgrade/keep.d/
endef

$(eval $(call BuildPackage,r3g-ui))
