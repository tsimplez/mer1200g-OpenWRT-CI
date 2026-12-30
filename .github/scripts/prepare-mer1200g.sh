#!/bin/bash
# SPDX-License-Identifier: MIT
# Run from the ImmortalWrt checkout; keep this device path isolated from other targets.
set -euo pipefail

CI_ROOT=${GITHUB_WORKSPACE:?GITHUB_WORKSPACE must identify the CI checkout}
REPORT_DIR="$CI_ROOT/build-reports"
test -f include/toplevel.mk

case "${1:-}" in
  source)
    PATCH_FILE="$CI_ROOT/Patches/MER1200G/0001-native-support.patch"
    mkdir -p "$REPORT_DIR"
    # Nested kernel patches contain whitespace as part of their patch context.
    if git apply --whitespace=nowarn "$PATCH_FILE" 2> "$REPORT_DIR/mer1200g-apply-check.log"; then
      PATCH_STATE=applied
    elif git apply --reverse --check --whitespace=nowarn "$PATCH_FILE" 2>> "$REPORT_DIR/mer1200g-apply-check.log"; then
      PATCH_STATE=already-present
    else
      cat "$REPORT_DIR/mer1200g-apply-check.log" >&2
      echo 'MER1200G source support is neither applicable nor present verbatim; review the upstream change.' >&2
      exit 1
    fi
    printf 'source_commit=%s\npatch_state=%s\n' "$(git rev-parse HEAD)" "$PATCH_STATE" |
      tee "$REPORT_DIR/mer1200g-source.txt"
    ;;
  feeds)
    # Kconfig parses installed packages even when .config does not select them.
    # This board needs neither the video feed's Qt packages nor Airoha PON.
    FEEDS_CONFIG=feeds.conf
    if [[ ! -f "$FEEDS_CONFIG" ]]; then
      FEEDS_CONFIG=feeds.conf.default
    fi
    sed -E '/^src-[[:alnum:]_-]+([[:blank:]]+--[^[:blank:]]+)*[[:blank:]]+(video|pon_drivers|pon_userspace)([[:blank:]]|$)/d' \
      "$FEEDS_CONFIG" > feeds.conf.mer1200g
    mv -f feeds.conf.mer1200g feeds.conf
    ;;
  settings)
    cat "$CI_ROOT/Config/MER1200G.txt" > .config
    if [ -f "$CI_ROOT/Config/PRIVATE.txt" ]; then
      cat "$CI_ROOT/Config/PRIVATE.txt" >> .config
    fi
    if [ -n "${WRT_PACKAGE:-}" ]; then
      printf '%s\n' "${WRT_PACKAGE//\\n/$'\n'}" >> .config
    fi
    ;;
  verify-config)
    for symbol in \
      TARGET_ramips TARGET_ramips_mt7620 TARGET_ramips_mt7620_DEVICE_mercury_mer1200g-v1 \
      TARGET_ROOTFS_INITRAMFS TARGET_ROOTFS_SQUASHFS LUCI_LANG_zh_Hans \
      PACKAGE_luci PACKAGE_luci-theme-vantage PACKAGE_luci-i18n-vantage-theme-zh-cn PACKAGE_luci-i18n-base-zh-cn \
      PACKAGE_dropbear PACKAGE_firewall4 PACKAGE_dnsmasq-full \
      PACKAGE_ppp-mod-pppoe PACKAGE_kmod-mt76x2 PACKAGE_kmod-rt2800-soc PACKAGE_kmod-switch-rtl8367b; do
      grep -Fxq "CONFIG_$symbol=y" .config || {
        echo "Required MER1200G option missing after defconfig: CONFIG_$symbol=y" >&2
        exit 1
      }
    done
    test "$(grep -Ec '^CONFIG_TARGET_.*_DEVICE_.*=y$' .config)" -eq 1
    KERNEL_SERIES=$(sed -nE 's/^CONFIG_LINUX_([0-9]+)_([0-9]+)=y$/\1.\2/p' .config)
    KERNEL_PATCH_DIR="target/linux/ramips/patches-$KERNEL_SERIES"
    if [[ ! -f "$KERNEL_PATCH_DIR/333-MIPS-ralink-use-appended-DT-for-MER1200G.patch" ||
          ! -f "$KERNEL_PATCH_DIR/334-mt7620-avoid-direct-jal-in-timing-entropy.patch" ]]; then
      echo "MER1200G boot patches are missing for the selected kernel: $KERNEL_SERIES" >&2
      exit 1
    fi
    echo 'MER1200G single-device configuration and boot patches verified.'
    ;;
  *) echo 'Usage: prepare-mer1200g.sh {source|feeds|settings|verify-config}' >&2; exit 2 ;;
esac
