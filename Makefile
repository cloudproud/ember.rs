.DEFAULT_GOAL := build
RUNTIME_ASSETS := edge_core.wasm ember_sql.wasm ember-proto.tar.gz
include runtime.mk

FEATURES := axum,actix-web,opentelemetry

.PHONY: build lint test smoke core check-runtime check-version

build:
	cargo build --features $(FEATURES)

lint:
	cargo clippy --all-targets --features $(FEATURES) -- -D warnings
	cargo clippy --all-targets --no-default-features -- -D warnings
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --features $(FEATURES)

test:
	cargo test --features $(FEATURES)
	cargo test --no-default-features --lib
	cargo run --example access --features axum

smoke:
	cargo run --example smoke --features axum

# Refresh both modules, generated protobuf types and contract vectors together from the pinned runtime.
core: runtime
	install -m 644 "$(RUNTIME_DIR)/edge_core.wasm" "$(RUNTIME_DIR)/ember_sql.wasm" src/
	cargo run --locked --manifest-path tools/gen/Cargo.toml -- "$(RUNTIME_DIR)" src/pb
	install -m 644 $(addprefix "$(RUNTIME_DIR)"/proto/vectors/,access.json fingerprint.json http.json keys.json operations.json redact.json redact-spans.json signatures.json) tests/vectors/
	install -m 644 "$(RUNTIME_DIR)/proto/conformance/operations.py" tests/conformance/

check-runtime: core
	git diff --exit-code --stat -- src/edge_core.wasm src/ember_sql.wasm src/pb tests/vectors tests/conformance

# The version a release tag names.
check-version:
	@cargo metadata --locked --no-deps --format-version 1 | \
	  jq -e --arg version "$(VERSION)" 'all(.packages[]; "v" + .version == $$version)' >/dev/null || \
	  { echo "$(VERSION) is not the version of the crate" >&2; exit 1; }
