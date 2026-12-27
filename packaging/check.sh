#!/bin/sh
# Release artifact checks; run on an isolated Debian/Ubuntu CI runner.
set -eu
version=0.0.0-dev
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
make install DESTDIR="$stage" VERSION="$version"
test "$("$stage/usr/local/bin/fiere" -version)" = "$version"
test "$("$stage/usr/local/sbin/fiered" -version)" = "$version"
test -s "$stage/usr/local/share/man/man1/fiere.1"
test -s "$stage/usr/local/share/man/man8/fiered.8"
make uninstall DESTDIR="$stage"
test -z "$(find "$stage" -type f -print -quit)"
for arch in amd64 arm64 386 arm; do
    case "$arch" in
        386) debarch=i386 ;;
        arm) debarch=armhf ;;
        *) debarch=$arch ;;
    esac
    make deb GOARCH="$arch" GOARM=7 VERSION="$version"
    package="build/fiere_0.0.0~dev_${debarch}.deb"
    test "$(dpkg-deb -f "$package" Package)" = fiere
    test "$(dpkg-deb -f "$package" Architecture)" = "$debarch"
    test "$(dpkg-deb -f "$package" Version)" = 0.0.0~dev
    dpkg-deb --contents "$package"
    extracted="$stage/$arch"
    dpkg-deb -x "$package" "$extracted"
    for binary in usr/bin/fiere usr/sbin/fiered; do
        test "$(stat -c %s "$extracted/$binary")" -le 10485760
        file "$extracted/$binary" | grep -q 'statically linked'
        stat -c '%n %s bytes' "$extracted/$binary"
    done
    gzip -t "$extracted/usr/share/man/man1/fiere.1.gz"
    gzip -t "$extracted/usr/share/man/man8/fiered.8.gz"
    test -s "$extracted/usr/lib/systemd/system/fiered.service"
done
test "$(go list -m | wc -l)" -eq 1
