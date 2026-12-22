# lauger's server in a small image without a shell, running as a normal user.
# See deploy/README.md. Both images can be replaced by copies in your own registry:
#   docker build --build-arg RUST=... --build-arg BASE=... -t lauger .
ARG RUST=rust:1.97-slim-bookworm
ARG BASE=gcr.io/distroless/cc-debian12:nonroot

FROM ${RUST} AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY web web
RUN cargo build --release --locked --bin lauger && mkdir /data

FROM ${BASE}
COPY --from=build /src/target/release/lauger /usr/local/bin/lauger
# A new volume mounted here gets the same owner
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
WORKDIR /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/lauger"]
# lauger listens beyond the container only with sign-in and HTTPS, so add
# --tls-cert and --tls-key, or --public-url and --proxy.
CMD ["serve", "--sign-in", "--listen", "0.0.0.0", "--dir", "/data/searches"]
