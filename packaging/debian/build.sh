#!/bin/sh
# Invoked only by make deb, against its dedicated staging directory.
set -eu
version=$1
arch=$2
root=build/deb-root
install -d "$root/DEBIAN" "$root/usr/lib/systemd/system" "$root/usr/share/doc/fiere"
install -m 0644 packaging/fiered.service "$root/usr/lib/systemd/system/fiered.service"
install -m 0755 packaging/debian/postinst "$root/DEBIAN/postinst"
install -m 0644 README.md docs/commissioning.md "$root/usr/share/doc/fiere/"
gzip -n -f "$root/usr/share/man/man1/fiere.1" "$root/usr/share/man/man8/fiered.8"
cat > "$root/DEBIAN/control" <<CONTROL
Package: fiere
Version: $version
Architecture: $arch
Maintainer: Kevin Payne <13438995+oorrwullie@users.noreply.github.com>
Section: net
Priority: optional
Depends: adduser
Homepage: https://github.com/oorrwullie/fiere
Description: Decentralized encrypted Unix socket transport
 Fiere discovers nearby Linux machines and securely reflects native Unix
 sockets between explicitly paired peers. No central service is required.
CONTROL
dpkg-deb --root-owner-group --build "$root" "build/fiere_${version}_${arch}.deb"
