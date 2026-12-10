BINARY_USH     := ush
BINARY_BROKER  := ush-broker
INSTALL_DIR    := $(HOME)/.local/bin
SYSTEMD_DIR    := $(HOME)/.config/systemd/user
BUILD_DIR      := build

FOUNDATION  ?= foundation
FOUNDATIONC ?= foundationc
MEMBERS     := core ush $(wildcard ush-broker)

.PHONY: all build build-shim build-programs install uninstall test lint fmt redteam test-dsh clean kill

all: build

build: build-shim build-programs

CC ?= cc
SHIM_SRC := native/ush-chown-shim.c
SHIM_SO  := $(BUILD_DIR)/ush-chown-shim.so

build-shim:
	@echo "-> build LD_PRELOAD shim"
	@mkdir -p $(BUILD_DIR)
	@$(CC) -shared -fPIC -O2 -o $(SHIM_SO) $(SHIM_SRC)

build-programs:
	@echo "-> build ush and ush-broker"
	@$(FOUNDATION) build . -o $(BUILD_DIR)

install: build
	@echo "-> install binaries to $(INSTALL_DIR)"
	@mkdir -p $(INSTALL_DIR)
	@install -m 755 $(BUILD_DIR)/$(BINARY_USH) $(INSTALL_DIR)/$(BINARY_USH)
	@if [ -f $(BUILD_DIR)/$(BINARY_BROKER) ]; then install -m 755 $(BUILD_DIR)/$(BINARY_BROKER) $(INSTALL_DIR)/$(BINARY_BROKER); fi
	@echo "  link dsh (developer profile) to ush"
	@ln -sf $(BINARY_USH) $(INSTALL_DIR)/dsh
	@echo "  link the guest commands to ush in $(INSTALL_DIR)/../lib/ush/bin"
	@mkdir -p $(INSTALL_DIR)/../lib/ush/bin
	@for tool in perm cpak run restart dsh bwrap pkg apt apt-get apt-cache apt-mark dpkg dpkg-reconfigure systemctl scan guard quarantine code git; do ln -sf $(INSTALL_DIR)/$(BINARY_USH) $(INSTALL_DIR)/../lib/ush/bin/$$tool; done
	@echo "  install prebuilt LD_PRELOAD shim to $(INSTALL_DIR)/../lib/ush"
	@mkdir -p $(INSTALL_DIR)/../lib/ush
	@install -m 644 $(SHIM_SO) $(INSTALL_DIR)/../lib/ush/ush-chown-shim.so
	@if command -v systemctl >/dev/null 2>&1; then \
		echo "-> install systemd unit to $(SYSTEMD_DIR)"; \
		mkdir -p $(SYSTEMD_DIR); \
		install -m 644 systemd/ush-broker.service $(SYSTEMD_DIR)/ush-broker.service; \
		systemctl --user daemon-reload; \
		systemctl --user enable ush-broker.service; \
		systemctl --user restart ush-broker.service; \
	fi
	@echo "OK USH installed"

uninstall:
	@if command -v systemctl >/dev/null 2>&1; then \
		systemctl --user stop ush-broker.service 2>/dev/null || true; \
		systemctl --user disable ush-broker.service 2>/dev/null || true; \
		rm -f $(SYSTEMD_DIR)/ush-broker.service; \
		systemctl --user daemon-reload; \
	fi
	@rm -f $(INSTALL_DIR)/$(BINARY_USH) $(INSTALL_DIR)/$(BINARY_BROKER) $(INSTALL_DIR)/dsh
	@rm -f $(INSTALL_DIR)/../lib/ush/ush-chown-shim.so
	@rm -rf $(INSTALL_DIR)/../lib/ush/bin
	@echo "OK removed"

test:
	@$(FOUNDATION) test core

lint:
	@for member in $(MEMBERS); do \
		$(FOUNDATIONC) format --check $$member || exit 1; \
		$(FOUNDATIONC) imports --check $$member || exit 1; \
		(cd $$member && $(FOUNDATIONC) lint .) || exit 1; \
	done

fmt:
	@for member in $(MEMBERS); do \
		$(FOUNDATIONC) format --write $$member; \
		$(FOUNDATIONC) imports --write $$member; \
	done

redteam: build
	@bash test/redteam/run.sh

test-dsh:
	@dsh -c "bash $(CURDIR)/test/dsh/podman-test.sh"

kill:
	@pkill -TERM -x $(BINARY_USH) 2>/dev/null || true
	@pkill -TERM -x $(BINARY_BROKER) 2>/dev/null || true

clean:
	@rm -rf $(BUILD_DIR)
