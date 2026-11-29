# Build the official AmneziaWG userspace backend from a pinned upstream commit.
FROM golang:1.25.12 AS awg-go
ARG AWG_GO_COMMIT=b5928efb6ca19f0153958460c3d141f04abc5c2e
RUN apt-get update \
    && apt-get install --yes --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/amnezia-vpn/amneziawg-go.git /awg \
    && cd /awg \
    && git checkout "${AWG_GO_COMMIT}" \
    && go mod download \
    && go mod verify \
    && go build -ldflags '-linkmode external -extldflags "-fno-PIC -static"' -v -o /usr/bin

# Build the official AmneziaWG tools at the matching 3.1 release.
FROM alpine:3.22 AS awg-tools
ARG AWG_TOOLS_COMMIT=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
RUN apk add --no-cache git build-base linux-headers
RUN git clone https://github.com/amnezia-vpn/amneziawg-tools.git /amneziawg-tools \
    && cd /amneziawg-tools \
    && git checkout "${AWG_TOOLS_COMMIT}" \
    && cd src \
    && make

# Runtime image intentionally contains only the networking tools needed by wg-quick.
FROM alpine:3.22
RUN apk add --no-cache iproute2 iptables bash
COPY --from=awg-tools /amneziawg-tools/src/wg /usr/bin/awg
COPY --from=awg-tools /amneziawg-tools/src/wg-quick/linux.bash /usr/bin/awg-quick
RUN chmod 0755 /usr/bin/awg /usr/bin/awg-quick \
    && ln -s /usr/bin/awg /usr/bin/wg \
    && ln -s /usr/bin/awg-quick /usr/bin/wg-quick
COPY --from=awg-go /usr/bin/amneziawg-go /usr/bin/amneziawg-go
COPY docker/amneziawg/entrypoint.sh /usr/local/bin/amnezia-panel-container
RUN mkdir -p /etc/amnezia-panel /run /tmp \
    && touch /etc/amnezia-panel/server.conf \
    && chmod 0755 /usr/local/bin/amnezia-panel-container
ENTRYPOINT ["/usr/local/bin/amnezia-panel-container"]
