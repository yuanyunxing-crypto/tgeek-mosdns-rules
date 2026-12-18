include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-tgeek-mosdns-rules
PKG_VERSION:=1.0.0
PKG_RELEASE:=4
PKG_LICENSE:=MIT
PKG_MAINTAINER:=TGEEK
LUCI_TITLE:=TGEEK MosDNS Rules (preview 4)
LUCI_DEPENDS:=+luci-base +rpcd +python3 +curl
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk
