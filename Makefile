EMBER_DIR ?= ../ember-v1
FEATURES := axum,actix-web,opentelemetry

.PHONY: build lint test smoke core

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

# Refresh the embedded inputs together from one Ember checkout: the edge-core module (Rust wasm32-wasip1 target),
# the generated protobuf types and the contract vectors. Ordinary builds use the checked-in copies.
core:
	cargo rustc --manifest-path "$(EMBER_DIR)/Cargo.toml" --locked --release --target wasm32-wasip1 -p edge-core \
		--lib --crate-type cdylib -- -C strip=symbols
	cp "$(or $(CARGO_TARGET_DIR),$(EMBER_DIR)/target)/wasm32-wasip1/release/edge_core.wasm" src/edge_core.wasm
	cargo run --manifest-path tools/gen/Cargo.toml -- "$(EMBER_DIR)" src/pb
	cp "$(EMBER_DIR)"/proto/vectors/http.json "$(EMBER_DIR)"/proto/vectors/keys.json \
		"$(EMBER_DIR)"/proto/vectors/signatures.json tests/vectors/
