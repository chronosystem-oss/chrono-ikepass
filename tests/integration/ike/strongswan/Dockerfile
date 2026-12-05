# strongSwan for the IKE integration test (design §10.3): AlmaLinux 10 with EPEL's 6.0.6, the
# same build a RHEL-family gateway runs, with ML-KEM through OpenSSL 3.5 (Debian trixie's 6.0.1
# has none). Bump STRONGSWAN_RPM when EPEL publishes an update (old builds leave the mirror).
# Used for both the gateway (eap-radius, DAE) and the client (eap-mschapv2).
FROM almalinux:10
ARG STRONGSWAN_RPM=6.0.6-1.el10_3
RUN dnf -y -q install epel-release \
 && dnf -y -q install strongswan-${STRONGSWAN_RPM} iproute \
 && dnf clean all \
 && rm -rf /etc/strongswan/swanctl /etc/strongswan/strongswan.conf \
 && ln -s /etc/swanctl /etc/strongswan/swanctl \
 && ln -s /etc/strongswan.conf /etc/strongswan/strongswan.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
