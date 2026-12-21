//! Regenerates `src/pb/` from the protos of an Ember checkout: `cargo run --manifest-path tools/gen/Cargo.toml --
//! EMBER_DIR OUT_DIR`. A pure-Rust protobuf compiler (protox) needs no system `protoc`.

use std::path::PathBuf;

const FILES: &[&str] = &["ember/v1/connection.proto", "ember/v1/instance.proto", "ember/v1/capture.proto"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(ember), Some(out)) = (args.next(), args.next()) else {
        return Err("usage: ember-gen EMBER_DIR OUT_DIR".into());
    };
    let fds = protox::compile(FILES, [PathBuf::from(ember).join("proto")])?;
    prost_build::Config::new()
        .out_dir(out)
        // The registration answer holds the tenant hash key.
        .skip_debug([".ember.v1.InstanceRegistered", ".ember.v1.ConnectionKey"])
        .compile_fds(fds)?;
    Ok(())
}
