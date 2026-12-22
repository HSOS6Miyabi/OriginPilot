include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-originpilot
PKG_VERSION:=1.0
PKG_RELEASE:=2

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-originpilot
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=OriginPilot service status and controls
  PKGARCH:=all
  DEPENDS:=+luci-base +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus
endef

define Package/luci-app-originpilot/description
OriginPilot-only service controls for LuCI. Install the OriginPilot binary
and its procd init script separately using the matching router distribution.
endef

define Build/Compile
endef

define Package/luci-app-originpilot/install
	sh ./install-files.sh "$(1)"
endef

define Package/luci-app-originpilot/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload
endef

define Package/luci-app-originpilot/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload
endef

$(eval $(call BuildPackage,luci-app-originpilot))
