FROM alpine:3.24

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    HOME=/tmp \
    TMPDIR=/tmp

RUN apk add --no-cache \
        python3 \
        py3-flask \
        py3-gunicorn \
        py3-dnspython \
        py3-cryptography \
        py3-idna \
        py3-yaml \
        ca-certificates \
        knot \
        su-exec \
    && addgroup -S -g 1000 ity \
    && adduser -S -D -H -u 1000 -G ity -s /sbin/nologin ity \
    && rm -rf /run /tmp \
    && ln -s /dev/shm /run \
    && ln -s /dev/shm /tmp

WORKDIR /app
COPY gunicorn.conf.py /app/gunicorn.conf.py
COPY src /app/src
RUN python3 -m compileall -q /app/src /app/gunicorn.conf.py

COPY inittab /etc/inittab
COPY bin/ /usr/local/bin/
RUN chmod 755 /usr/local/bin/start_up /usr/local/bin/start_syslog \
        /usr/local/bin/start_knot /usr/local/bin/start_despool \
        /usr/local/bin/start_api /usr/local/bin/start_shutdown

VOLUME ["/opt/data"]
EXPOSE 8080 53/tcp 53/udp

COPY build.txt /usr/local/etc/build.txt
CMD ["/usr/local/bin/start_up"]
