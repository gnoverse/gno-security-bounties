#!/bin/sh
# Populate the local GNOHOME module cache from this checkout's GNOROOT/examples.
#
# gno test resolves non-workspace imports through the public RPC fetcher by
# default, which can fetch on-chain versions of examples packages that do not
# match the local GNOROOT/stdlibs.  For local development we prefer the
# examples packages that ship with the same GNOROOT.
set -eu

if [ -z "${GNOROOT:-}" ]; then
	GNOROOT="$(gno env GNOROOT 2>/dev/null || true)"
fi
[ -n "${GNOROOT:-}" ] || GNOROOT="$HOME/oc/gno"
# .gno env root: use GNOHOME if set, else the default location used by gno.
GNOHOME="${GNOHOME:-$HOME/.config/gno}"
EXAMPLES="$GNOROOT/examples/gno.land"
MODCACHE="$GNOHOME/pkg/mod"
MARKERS="$MODCACHE/.markers"

[ -d "$EXAMPLES" ] || { echo "examples dir not found: $EXAMPLES" >&2; exit 1; }
mkdir -p "$MARKERS"

# Build a small Go helper (run inside GNOROOT so the module resolves) that
# prints the package address used by gno's modcache marker file names.
HELPER="$(mktemp /tmp/gno-pkgaddr-XXXXXX.go)"
trap 'rm -f "$HELPER"' EXIT
cat >"$HELPER" <<'EOF'
package main

import (
	"fmt"
	"os"

	"github.com/gnolang/gno/gnovm/pkg/gnolang"
)

func main() {
	for _, p := range os.Args[1:] {
		fmt.Printf("%s %s\n", p, gnolang.DerivePkgBech32Addr(p))
	}
}
EOF

# Collect module paths from local examples.
LIST="$(mktemp /tmp/gno-pkgs-XXXXXX.txt)"
trap 'rm -f "$HELPER" "$LIST"' EXIT
find "$EXAMPLES" -name gnomod.toml -print | while IFS= read -r mod; do
	dir="$(dirname "$mod")"
	# Extract module = "..." from gnomod.toml.
	modpath="$(sed -n 's/^module = "\(.*\)"$/\1/p' "$mod" | head -n 1)"
	[ -n "$modpath" ] || continue
	rel="${dir#"$GNOROOT/examples/"}"
	mkdir -p "$MODCACHE/$modpath"
	rm -rf "$MODCACHE/$modpath"/*
	cp -R "$dir/." "$MODCACHE/$modpath/"
	printf '%s\n' "$modpath" >>"$LIST"
done
sort -u "$LIST" -o "$LIST"

# Compute and create missing marker files.
(cd "$GNOROOT" && xargs go run "$HELPER" <"$LIST") | while read -r modpath addr; do
	[ -n "$addr" ] || continue
	if [ ! -f "$MARKERS/$addr" ]; then
		: >"$MARKERS/$addr"
	fi
done
