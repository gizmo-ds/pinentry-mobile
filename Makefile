PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
DESTDIR ?=
GO ?= go
BINARY := pinentry-mobile

.PHONY: all generate build test install
all: build

generate:
	$(GO) generate ./web

build: generate
	install -d bin
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/$(BINARY) ./cmd/pinentry-mobile

test: generate
	$(GO) test -race ./...

install: build
	install -Dm755 bin/$(BINARY) $(DESTDIR)$(BINDIR)/$(BINARY)
	ln -sfn $(BINARY) $(DESTDIR)$(BINDIR)/askpass-mobile
	install -Dm644 deploy/pinentry-mobile.service $(DESTDIR)$(PREFIX)/lib/systemd/system/pinentry-mobile.service
	install -Dm644 deploy/pinentry-mobile-user.service $(DESTDIR)$(PREFIX)/lib/systemd/user/pinentry-mobile.service
