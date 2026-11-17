# FreeRADIUS 3.2 with the shipped contrib/freeradius files, unchanged except for the
# test-only values below. Build context: the repository root.
FROM freeradius/freeradius-server:3.2.10

ARG RADDB=/etc/freeradius
COPY contrib/freeradius/mods-available/ikepass ${RADDB}/mods-available/ikepass
COPY contrib/freeradius/mods-available/eap ${RADDB}/mods-available/eap
COPY contrib/freeradius/mods-available/mschap ${RADDB}/mods-available/mschap
COPY contrib/freeradius/sites-available/ikepass ${RADDB}/sites-available/ikepass
COPY contrib/freeradius/clients.conf ${RADDB}/clients.conf

# Test-only: ikepass runs on the Docker host, and a fixed RADIUS secret.
RUN sed -i 's#https://127.0.0.1:8443#https://host.docker.internal:18443#' ${RADDB}/mods-available/ikepass \
 && sed -i 's#CHANGE-ME-to-32-or-more-random-characters#it-radius-secret-0123456789abcdef#' ${RADDB}/clients.conf \
 && rm -f ${RADDB}/sites-enabled/default ${RADDB}/sites-enabled/inner-tunnel \
 && ln -s ../sites-available/ikepass ${RADDB}/sites-enabled/ikepass \
 && ln -s ../mods-available/ikepass ${RADDB}/mods-enabled/ikepass
