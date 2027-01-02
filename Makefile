PROFILE ?= debug
# Set STORAGE_OFF=1 to bake `init.storage=off` into the HBI command
# line. The kernel then skips PCI/NVMe discovery so a USB boot cannot
# program MSI or bus-master a live NVMe. Default remains storage on.
STORAGE_OFF ?=
HUESOS_BOOT_SELFTEST ?=
CARGO_FLAGS := $(if $(filter release,$(PROFILE)),--release,) $(if $(filter 1,$(HUESOS_BOOT_SELFTEST)),--features boot-selftest,)

# Build the boot crate (which produces the final kernel ELF "huesos-boot").
# We build explicitly with -p to avoid pulling in dev tools (clap etc.)
# that require std and break no_std kernel builds.
CARGO_BUILD := cargo build -p huesos-boot $(CARGO_FLAGS) \
	-Z build-std=core,compiler_builtins,alloc \
	-Z build-std-features=compiler-builtins-mem

ISO := build/huesos.iso

.PHONY: all hives build build-release build-test build-test-release run run-release run-test run-test-release iso iso-release iso-test iso-test-release clean fmt fmt-check test test-hxfs-features migration-check image-check policy-check storage-gate audit audit-check bench-check clippy

all: build

build:
	@if [ "$(HUESOS_SMOKE_SKIP_BUILD)" = "1" ]; then \
		if [ -f $(ISO) ]; then \
			echo "HUESOS_SMOKE_SKIP_BUILD=1: reusing prebuilt $(ISO)"; \
		else \
			echo "HUESOS_SMOKE_SKIP_BUILD=1 but $(ISO) is missing" >&2; exit 1; \
		fi; \
	else \
		bash scripts/ensure-hbi-signing-key.sh; \
		eval "$$(bash scripts/win-tmp-env.sh)"; \
		HUESOS_HBI_VERIFY_KEY_HEX="$$(cat build/hbi-verify-key.hex)" $(CARGO_BUILD); \
	fi

build-release:
	$(MAKE) build PROFILE=release

build-test:
	$(MAKE) build PROFILE=$(PROFILE) HUESOS_BOOT_SELFTEST=1

build-test-release:
	$(MAKE) build PROFILE=release HUESOS_BOOT_SELFTEST=1

iso: build
	@if [ "$(HUESOS_SMOKE_SKIP_BUILD)" = "1" ]; then \
		echo "HUESOS_SMOKE_SKIP_BUILD=1: skipping mkiso (prebuilt ISO)"; \
	else \
		STORAGE_OFF=$(STORAGE_OFF) bash scripts/mkiso.sh $(PROFILE); \
	fi

iso-release: build-release
	@if [ "$(HUESOS_SMOKE_SKIP_BUILD)" = "1" ]; then \
		echo "HUESOS_SMOKE_SKIP_BUILD=1: skipping mkiso (prebuilt ISO)"; \
	else \
		STORAGE_OFF=$(STORAGE_OFF) bash scripts/mkiso.sh release; \
	fi

iso-test: build-test
	STORAGE_OFF=$(STORAGE_OFF) bash scripts/mkiso.sh $(PROFILE)

iso-test-release: build-test-release
	STORAGE_OFF=$(STORAGE_OFF) bash scripts/mkiso.sh release

run: iso
	bash scripts/run.sh $(PROFILE)

run-release: iso-release
	bash scripts/run.sh release

run-test: iso-test
	bash scripts/run.sh $(PROFILE)

run-test-release: iso-test-release
	bash scripts/run.sh release

test:
	bash scripts/test-host.sh

hives:
	python3 tools/hive/make_hives.py
	python3 tools/hive/make_hives.py --check

# The ordinary host suite builds huesos-hxfs without optional engines. This
# second gate is the production storage composition used by the encrypted
# NVMe soak: encryption + compression + Hxblob must work together, not only as
# three independently green feature sets.
test-hxfs-features:
	RUST_MIN_STACK=16777216 cargo test -p huesos-hxfs \
		--target x86_64-unknown-linux-gnu \
		--no-default-features --features crypto-aes-gcm,compression-engines,hxblob

# Current-format image generation + real writer round-trip; legacy stays read-only.
image-check:
	cargo fmt --manifest-path tools/hxfs-seed/Cargo.toml --all -- --check
	python3 tools/test-hxfs-images.py
	python3 tools/test-gpt-image.py
	RUST_MIN_STACK=16777216 cargo test --manifest-path tools/hxfs-seed/Cargo.toml \
		--target x86_64-unknown-linux-gnu
	cargo clippy --manifest-path tools/hxfs-seed/Cargo.toml --bins \
		--target x86_64-unknown-linux-gnu -- -D warnings

# Explicit HxFS v6 -> v7 migration: legacy mounts stay read-only until this
# journaled host tool publishes v7 Hxblob refcounts and format stamps.
migration-check:
	bash scripts/test-hxfs-migration.sh

audit:
	python3 tools/audit-safety.py

policy-check:
	python3 tools/check-policy-crates.py

storage-gate:
	python3 tools/check-storage-production-gate.py

audit-check:
	python3 tools/check-safety-budget.py
	python3 tools/hive/make_hives.py --check
	python3 tools/check-lock-policy.py
	python3 tools/check-policy-crates.py
	python3 tools/check-hues-async-noalloc.py
	python3 tools/check-poll-budgets.py
	python3 tools/check-huesos-object-lock-policy.py
	python3 tools/check-kernel-no-pci.py
	python3 tools/check-doc-links.py
	python3 -m unittest discover -s tools/tests
	python3 tools/fmt-all.py --check

# Stage E.4: the deterministic half of the storage benchmark is
# compared byte-exactly against the committed baseline, and the timing
# half is compared against a second run in the same invocation so that
# cross-machine variance cannot produce a false failure. Refresh the
# baseline deliberately with:
#   python3 tools/storage-bench.py --update-baseline tools/baselines/storage-bench.json
bench-check:
	mkdir -p build
	python3 tools/storage-bench.py --iterations 3 --blocks 256 \
		--baseline tools/baselines/storage-bench.json --self-compare \
		--output build/storage-bench.json

clippy:
	bash scripts/clippy.sh

clean:
	cargo clean
	rm -rf build

fmt:
	python3 tools/fmt-all.py

fmt-check:
	python3 tools/fmt-all.py --check
