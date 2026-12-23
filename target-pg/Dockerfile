FROM postgres:16-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-16-pgaudit \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/log/postgresql /etc/postgresql \
    && chown -R postgres:postgres /var/log/postgresql /etc/postgresql \
    && chmod 755 /var/log/postgresql

COPY postgresql.conf /etc/postgresql/postgresql.conf
COPY init.sql /docker-entrypoint-initdb.d/01_init.sql

CMD ["postgres", "-c", "config_file=/etc/postgresql/postgresql.conf"]
