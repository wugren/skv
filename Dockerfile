# Build the release binary and embedded console first with scripts/package.py.
FROM ubuntu:24.04

COPY src/target/release/skv-server /usr/local/bin/skv-server
WORKDIR /var/lib/skv-server
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/skv-server"]
CMD ["--config", "/var/lib/skv-server/config.yaml"]
