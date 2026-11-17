# eapol_test (wpa_supplicant) for the RADIUS integration test.
# Built from the pinned upstream release; checksum verified before building.

FROM debian:trixie-slim AS build
ARG WPA_VERSION=2.12
ARG WPA_SHA256=08e23937e16d0155e55cab2b51f51fbe10d80a1aa91c4e15442645059b737ef6
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates curl libssl-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLo wpa.tar.gz "https://w1.fi/releases/wpa_supplicant-${WPA_VERSION}.tar.gz" \
 && echo "${WPA_SHA256}  wpa.tar.gz" | sha256sum -c - \
 && tar xzf wpa.tar.gz
WORKDIR /src/wpa_supplicant-${WPA_VERSION}/wpa_supplicant
# Only what eapol_test needs: no Wi-Fi drivers, no D-Bus.
RUN printf '%s\n' \
      CONFIG_EAPOL_TEST=y CONFIG_IEEE8021X_EAPOL=y CONFIG_TLS=openssl \
      CONFIG_EAP_MSCHAPV2=y CONFIG_EAP_PEAP=y CONFIG_EAP_TTLS=y CONFIG_EAP_MD5=y \
      CONFIG_DRIVER_NONE=y CONFIG_CTRL_IFACE=y CONFIG_DEBUG_FILE=y > .config \
 && make -j"$(nproc)" eapol_test \
 && install -m 0755 eapol_test /usr/local/bin/eapol_test

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libssl3t64 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/eapol_test /usr/local/bin/eapol_test
ENTRYPOINT ["/usr/local/bin/eapol_test"]
