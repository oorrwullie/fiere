GO ?= go
GOFLAGS ?=
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
SBINDIR ?= $(PREFIX)/sbin
MANDIR ?= $(PREFIX)/share/man
DESTDIR ?=
GOOS ?= linux
GOARCH ?= $(shell $(GO) env GOARCH)

.PHONY: all build test check install uninstall clean
all: build
build:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build $(GOFLAGS) -trimpath -ldflags="-s -w" -o build/fiered ./cmd/fiered
test:
	$(GO) test $(GOFLAGS) ./...
check:
	$(GO) vet $(GOFLAGS) ./...
	$(GO) test $(GOFLAGS) -race ./...
install: build
	install -d "$(DESTDIR)$(SBINDIR)"
	install -m 0755 build/fiered "$(DESTDIR)$(SBINDIR)/fiered"
uninstall:
	rm -f "$(DESTDIR)$(SBINDIR)/fiered"
clean:
	rm -rf build
