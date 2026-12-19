include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-tgeek-mosdns-rules
PKG_VERSION:=1.0.0
PKG_RELEASE:=8
PKG_LICENSE:=MIT
PKG_MAINTAINER:=TGEEK
LUCI_TITLE:=TGEEK MosDNS Rules (preview 8)
LUCI_DEPENDS:=+luci-base +rpcd +python3 +curl +bind-dig
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk
