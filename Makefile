.DEFAULT_GOAL := build
RUNTIME_ASSETS := edge_core.wasm ember-proto.tar.gz
include runtime.mk

FEATURES := axum,actix-web,opentelemetry

.PHONY: build lint test smoke core check-runtime check-version

build:
	cargo build --features $(FEATURES)
	cargo build --release -p ember-envoy

lint:
	cargo clippy --all-targets --features $(FEATURES) -- -D warnings
	cargo clippy --all-targets --no-default-features -- -D warnings
	cargo clippy -p ember-envoy --all-targets -- -D warnings
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --features $(FEATURES)

test:
	cargo test --features $(FEATURES)
	cargo test --no-default-features --lib
	cargo test -p ember-envoy

smoke:
	cargo run --example smoke --features axum

# Refresh the embedded inputs together from the pinned runtime: the edge-core module, the generated protobuf types
# and the contract vectors. Ordinary builds use the checked-in copies.
core: runtime
	install -m 644 "$(RUNTIME_DIR)/edge_core.wasm" src/edge_core.wasm
	cargo run --locked --manifest-path tools/gen/Cargo.toml -- "$(RUNTIME_DIR)" src/pb
	install -m 644 $(addprefix "$(RUNTIME_DIR)"/proto/vectors/,http.json keys.json signatures.json) tests/vectors/

check-runtime: core
	git diff --exit-code --stat -- src/edge_core.wasm src/pb tests/vectors

# Both crates share the version a release tag names.
check-version:
	@cargo metadata --locked --no-deps --format-version 1 | \
	  jq -e --arg version "$(VERSION)" 'all(.packages[]; "v" + .version == $$version)' >/dev/null || \
	  { echo "$(VERSION) is not the version of both crates" >&2; exit 1; }
