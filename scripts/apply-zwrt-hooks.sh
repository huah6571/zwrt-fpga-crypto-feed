#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Apply or revert minimal opt-in kernel hooks on a clean fxfall/ZWRT checkout.
# Preserves upstream mode=olt, G7615/G100 FTTR defaults, and luci-app-prism untouched.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FEED_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
HOOK_DIR="$FEED_DIR/zwrt-hooks"

usage() {
	echo "Usage: $0 [--apply|--check|--revert] <ZWRT_DIR>"
	exit 1
}

MODE="--apply"
case "${1:-}" in
	--apply|--check|--revert) MODE="$1"; shift ;;
esac

ZWRT_DIR="${1:-}"
[ -n "$ZWRT_DIR" ] && [ -d "$ZWRT_DIR/.git" -o -f "$ZWRT_DIR/.git" ] || usage

PATCHES=(
	"$HOOK_DIR/001-fpga-olt-opt-in-crypto-mode.patch"
	"$HOOK_DIR/002-nnp-export-fpga-ext-hooks.patch"
)

if [ "$MODE" = "--revert" ]; then
	for (( i=${#PATCHES[@]}-1; i>=0; i-- )); do
		p="${PATCHES[$i]}"
		if git -C "$ZWRT_DIR" apply -R --check "$p" 2>/dev/null; then
			git -C "$ZWRT_DIR" apply -R "$p"
			echo "[REVERTED] $(basename "$p")"
		else
			echo "[SKIP] $(basename "$p") not applied"
		fi
	done
	exit 0
fi

for p in "${PATCHES[@]}"; do
	name="$(basename "$p")"
	if git -C "$ZWRT_DIR" apply -R --check "$p" 2>/dev/null; then
		echo "[ALREADY APPLIED] $name"
		continue
	fi
	if [ "$MODE" = "--check" ]; then
		git -C "$ZWRT_DIR" apply --check "$p"
		echo "[CHECK OK] $name"
	else
		git -C "$ZWRT_DIR" apply "$p"
		echo "[APPLIED] $name"
	fi
done

echo ""
echo "Next steps in $ZWRT_DIR:"
echo "  1) Add feed to feeds.conf.default:"
echo "     src-git zte_fpga https://github.com/huah6571/zwrt-fpga-crypto-feed.git"
echo "  2) ./scripts/feeds update zte_fpga && ./scripts/feeds install -a -p zte_fpga"
echo "  3) Select in menuconfig (opt-in):"
echo "     CONFIG_PACKAGE_kmod-zte-fpga-accel=y"
echo "     CONFIG_PACKAGE_zte-fpga-crypto=y"
echo "     CONFIG_PACKAGE_luci-app-zte-fpga=y"
echo "     CONFIG_PACKAGE_prism-core-mihomo-fpga=y   # optional"
echo "     CONFIG_PACKAGE_prism-core-singbox-fpga=y  # optional"
