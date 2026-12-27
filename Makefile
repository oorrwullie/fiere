GO ?= go
GOFLAGS ?=
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
SBINDIR ?= $(PREFIX)/sbin
MANDIR ?= $(PREFIX)/share/man
DESTDIR ?=
GOOS ?= linux
GOARCH ?= $(shell $(GO) env GOARCH)
VERSION ?= 0.0.0-dev
DEB_VERSION ?= $(subst -dev,~dev,$(VERSION))
DEB_ARCH = $(if $(filter 386,$(GOARCH)),i386,$(if $(filter arm,$(GOARCH)),armhf,$(GOARCH)))

.PHONY: all build test check install uninstall deb clean
all: build
build:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build $(GOFLAGS) -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o build/fiered ./cmd/fiered
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build $(GOFLAGS) -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o build/fiere ./cmd/fiere
test:
	$(GO) test $(GOFLAGS) ./...
check:
	$(GO) vet $(GOFLAGS) ./...
	$(GO) test $(GOFLAGS) -race ./...
install: build
	install -d "$(DESTDIR)$(SBINDIR)" "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)/man1" "$(DESTDIR)$(MANDIR)/man8"
	install -m 0755 build/fiered "$(DESTDIR)$(SBINDIR)/fiered"
	install -m 0755 build/fiere "$(DESTDIR)$(BINDIR)/fiere"
	install -m 0644 man/fiere.1 "$(DESTDIR)$(MANDIR)/man1/fiere.1"
	install -m 0644 man/fiered.8 "$(DESTDIR)$(MANDIR)/man8/fiered.8"
uninstall:
	rm -f "$(DESTDIR)$(SBINDIR)/fiered" "$(DESTDIR)$(BINDIR)/fiere" "$(DESTDIR)$(MANDIR)/man1/fiere.1" "$(DESTDIR)$(MANDIR)/man8/fiered.8"
deb:
	rm -rf build/deb-root
	@test "$(GOOS)" = linux
	@case "$(GOARCH)" in amd64|arm64|386) ;; arm) test "$(GOARM)" = 7 ;; *) echo "Unsupported Debian architecture: $(GOARCH)" >&2; exit 1 ;; esac
	$(MAKE) install PREFIX=/usr BINDIR=/usr/bin SBINDIR=/usr/sbin MANDIR=/usr/share/man DESTDIR="$(abspath build/deb-root)"
	sh packaging/debian/build.sh "$(DEB_VERSION)" "$(DEB_ARCH)"
clean:
	rm -rf build
