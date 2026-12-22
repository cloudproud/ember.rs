# Build from the repository root: docker build -f envoy/Dockerfile .
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p ember-envoy

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/ember-envoy /usr/local/bin/ember-envoy
EXPOSE 50051
ENTRYPOINT ["/usr/local/bin/ember-envoy"]
