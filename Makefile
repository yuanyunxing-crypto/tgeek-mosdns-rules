include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-tgeek-mosdns-rules
PKG_VERSION:=1.0.5
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_MAINTAINER:=TGEEK
LUCI_TITLE:=TGEEK MosDNS Rules
LUCI_DEPENDS:=+luci-base +rpcd +python3 +curl +bind-dig +ca-bundle +zstd
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk
