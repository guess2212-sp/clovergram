#!/usr/bin/env bash
# Lays the built client out the way a Linux desktop expects it, then wraps
# that tree in a tarball with both ways of installing it: install.sh for any
# distribution, and a PKGBUILD for Arch and Manjaro.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build=""
for candidate in "$root/out/Release" "$root/out/bin" "$root/out"; do
	if [ -f "$candidate/CloverGram" ]; then
		build="$candidate"
		break
	fi
done
version="$(awk '$1 == "AppVersionStr" { print $2 }' "$root/Telegram/build/version" | tr -d '[:space:]')"
name="CloverGram-$version-x86_64"
stage="$root/package/$name"

if [ -z "$build" ]; then
	echo "The client was not built: no CloverGram under $root/out." >&2
	find "$root/out" -maxdepth 2 -type f -name 'CloverGram*' >&2 || true
	exit 1
fi
echo "Packaging $build/CloverGram as $name."

rm -rf "$root/package"
mkdir -p "$stage/icons"

cp "$build/CloverGram" "$stage/"
if [ -f "$build/Updater" ]; then
	cp "$build/Updater" "$stage/"
fi
if [ -f "$build/TgWsProxy_linux" ]; then
	cp "$build/TgWsProxy_linux" "$stage/"
fi
cp "$root/lib/xdg/com.hoursgram.desktop.desktop" "$stage/"
cp "$root/lib/xdg/com.hoursgram.desktop.metainfo.xml" "$stage/"
cp "$root/lib/xdg/com.hoursgram.desktop.service" "$stage/"

for size in 16 32 48 64 128 256 512; do
	cp "$root/Telegram/Resources/art/icon$size.png" \
		"$stage/icons/${size}x${size}.png"
done

cat > "$stage/install.sh" <<'INSTALL'
#!/usr/bin/env bash
# Installs CloverGram for every user on this machine. Run it with sudo.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
prefix="${PREFIX:-/usr}"

install -Dm755 "$here/CloverGram" "$prefix/bin/CloverGram"
if [ -f "$here/Updater" ]; then
	install -Dm755 "$here/Updater" "$prefix/bin/CloverGramUpdater"
fi
if [ -f "$here/TgWsProxy_linux" ]; then
	install -Dm755 "$here/TgWsProxy_linux" "$prefix/bin/TgWsProxy_linux"
fi
install -Dm644 "$here/com.hoursgram.desktop.desktop" \
	"$prefix/share/applications/com.hoursgram.desktop.desktop"
install -Dm644 "$here/com.hoursgram.desktop.metainfo.xml" \
	"$prefix/share/metainfo/com.hoursgram.desktop.metainfo.xml"
install -Dm644 "$here/com.hoursgram.desktop.service" \
	"$prefix/share/dbus-1/services/com.hoursgram.desktop.service"
for size in 16 32 48 64 128 256 512; do
	install -Dm644 "$here/icons/${size}x${size}.png" \
		"$prefix/share/icons/hicolor/${size}x${size}/apps/com.hoursgram.desktop.png"
done

if command -v update-desktop-database >/dev/null 2>&1; then
	update-desktop-database -q "$prefix/share/applications" || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
	gtk-update-icon-cache -q -t -f "$prefix/share/icons/hicolor" || true
fi

echo "CloverGram is installed. Start it from the menu or run CloverGram."
INSTALL
chmod +x "$stage/install.sh"

cat > "$stage/PKGBUILD" <<PKGBUILD
# Builds an Arch/Manjaro package out of this folder. Run makepkg from here:
#   makepkg -si
pkgname=horusgram-bin
pkgver=${version}
pkgrel=1
pkgdesc='Telegram Desktop client with the CloverGram interface'
arch=('x86_64')
url='https://github.com/telegramdesktop/tdesktop'
license=('GPL-3.0-or-later')
depends=('glibc' 'glib2' 'gtk3' 'libx11' 'libxcb' 'fontconfig' 'freetype2'
         'libglvnd' 'alsa-lib' 'libpulse' 'hicolor-icon-theme')
provides=('horusgram')
conflicts=('horusgram')
options=('!strip')
source=()
sha256sums=()

package() {
	cd "\$startdir"
	install -Dm755 CloverGram "\$pkgdir/usr/bin/CloverGram"
	if [ -f Updater ]; then
		install -Dm755 Updater "\$pkgdir/usr/bin/CloverGramUpdater"
	fi
	if [ -f TgWsProxy_linux ]; then
		install -Dm755 TgWsProxy_linux "\$pkgdir/usr/bin/TgWsProxy_linux"
	fi
	install -Dm644 com.hoursgram.desktop.desktop \\
		"\$pkgdir/usr/share/applications/com.hoursgram.desktop.desktop"
	install -Dm644 com.hoursgram.desktop.metainfo.xml \\
		"\$pkgdir/usr/share/metainfo/com.hoursgram.desktop.metainfo.xml"
	install -Dm644 com.hoursgram.desktop.service \\
		"\$pkgdir/usr/share/dbus-1/services/com.hoursgram.desktop.service"
	for size in 16 32 48 64 128 256 512; do
		install -Dm644 "icons/\${size}x\${size}.png" \\
			"\$pkgdir/usr/share/icons/hicolor/\${size}x\${size}/apps/com.hoursgram.desktop.png"
	done
}
PKGBUILD

cat > "$stage/README.md" <<'README'
# CloverGram for Linux

Built on Rocky Linux 8, so it runs on anything with a glibc that new or
newer - Arch, Manjaro, Fedora, Ubuntu and the rest.

## Arch / Manjaro

```
makepkg -si
```

from this folder. That builds `horusgram-bin` and hands it to pacman, so
`pacman -R horusgram-bin` removes it again cleanly.

## Anything else

```
sudo ./install.sh
```

## Without installing

```
./CloverGram
```
README

cd "$root/package"
tar -cJf "$root/$name.tar.xz" "$name"
echo "PACKAGE_NAME=$name" >> "${GITHUB_ENV:-/dev/null}"
ls -lh "$root/$name.tar.xz"
