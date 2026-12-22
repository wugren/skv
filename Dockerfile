FROM ubuntu:24.04

COPY src/target/release/skv-server /usr/local/bin/skv-server
WORKDIR /var/lib/skv-server
USER 10001:10001
ENV SKV_CONTAINER=1
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/skv-server"]
