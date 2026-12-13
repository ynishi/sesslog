# The image of the service: the server's binary alone, no command-line tool and
# no SQLite. It sets no listen address; the deployment does (fly.toml).
#
# It uses nothing that needs BuildKit (no `syntax` directive, no `RUN --mount`,
# no heredoc, no `COPY --link`), so Docker's legacy builder builds it as well as
# BuildKit does. The price is no cache of the registry or the target directory
# between builds: a change of the sources rebuilds the dependencies too.

# The Rust version has no default here: `just image-build` reads it from
# rust-toolchain.toml, the one place it is written.
ARG RUST_VERSION

FROM rust:${RUST_VERSION}-slim-trixie AS build
WORKDIR /build
COPY . .
RUN cargo build --release --locked -p sesslog-server --bin sesslog-server

# Distroless of the builder's Debian release: glibc and a CA bundle, no shell
# and no package manager.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /build/target/release/sesslog-server /usr/local/bin/sesslog-server
# The TLS to the database verifies against the system's roots; this names the
# bundle the image carries.
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/sesslog-server"]
CMD ["serve"]
