FROM debian:bookworm-slim
ARG BUILDPLATFORM
ARG TARGETARCH

RUN echo "Building on platform: ${BUILDPLATFORM}"
RUN echo "Building for architecture: ${TARGETARCH}"

COPY ./_build/gateryx-client-${TARGETARCH}.deb /tmp/
COPY ./_build/gateryx-server-${TARGETARCH}.deb /tmp/
RUN mkdir -p /etc/logrotate.d && apt-get update && apt-get install -y libssl3 ca-certificates \
  /tmp/gateryx-client-${TARGETARCH}.deb /tmp/gateryx-server-${TARGETARCH}.deb && \
    rm -f /tmp/*.deb
RUN /usr/sbin/gateryx-server --version && /usr/bin/gateryx --help >/dev/null
ENTRYPOINT ["/usr/sbin/gateryx-server", "--auto-generate-missing"]
