ARG MYSHOP_IMAGE=panicless-myshop:local
FROM ${MYSHOP_IMAGE} AS transport
USER root
# Install only in this optional test image. No directory authorities or relays run at build time.
RUN apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tor && \
    command -v tor-gencert && \
    useradd --uid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin labuser
COPY requirements.txt /tmp/dependencies.txt
RUN python -m pip install --disable-pip-version-check --no-cache-dir --only-binary=:all: --require-hashes -r /tmp/dependencies.txt
ARG CHUTNEY_REV=379b689e3b6cea2b43cb451c116c3c7b79a0e5c8
ADD --checksum=sha256:ca24b6070d437a78a39fe3632023f57eb702a07b16c4f9805e91457bbf4d5e48 https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Fchutney/repository/archive.tar.gz?sha=${CHUTNEY_REV} /tmp/chutney.tar.gz
RUN mkdir /opt/chutney && tar xzf /tmp/chutney.tar.gz -C /opt/chutney --strip-components=1
ENV CHUTNEY_DATA_DIR=/tmp/ct CHUTNEY_START_TIME=100 CHUTNEY_DISABLE_IPV6=1 CHUTNEY_DNS_CONF=/dev/null HOME=/tmp
USER 10001:10001
RUN /opt/chutney/chutney --help >/dev/null

FROM transport AS isolated
COPY --chmod=0644 onion_client.py /shop/
CMD ["python", "-c", "from onion_client import main; raise SystemExit(main())"]
