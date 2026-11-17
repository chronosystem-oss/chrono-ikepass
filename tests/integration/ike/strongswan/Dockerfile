# strongSwan for the IKE integration test (design §10.3): Debian trixie's 6.0.1 packages,
# pinned. Bump STRONGSWAN_DEB when Debian publishes a security update (old versions leave
# the mirror). Used for both the gateway (eap-radius, DAE) and the client (eap-mschapv2).
FROM debian:trixie-slim
ARG STRONGSWAN_DEB=6.0.1-6+deb13u7
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      strongswan-charon=${STRONGSWAN_DEB} \
      strongswan-swanctl=${STRONGSWAN_DEB} \
      libcharon-extauth-plugins=${STRONGSWAN_DEB} \
      libcharon-extra-plugins=${STRONGSWAN_DEB} \
      libstrongswan-standard-plugins=${STRONGSWAN_DEB} \
      openssl-provider-legacy iproute2 \
 && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
