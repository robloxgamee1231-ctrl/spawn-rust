FROM python:3.12-slim
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /usr/local/bin/wgcf https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_linux_amd64 \
    && curl -fsSL -o /tmp/wireproxy.tar.gz https://github.com/windtf/wireproxy/releases/download/v1.1.3/wireproxy_linux_amd64.tar.gz \
    && tar -xzf /tmp/wireproxy.tar.gz -C /usr/local/bin wireproxy \
    && chmod +x /usr/local/bin/wgcf /usr/local/bin/wireproxy \
    && rm -f /tmp/wireproxy.tar.gz

COPY relay/server.py /app/server.original.py
COPY relay-warp/patch_server.py /app/patch_server.py
COPY relay-warp/make_wireproxy_config.py /app/make_wireproxy_config.py
COPY relay-warp/entrypoint.sh /app/entrypoint.sh
RUN python3 /app/patch_server.py /app/server.original.py /app/server.py \
    && rm -f /app/server.original.py /app/patch_server.py \
    && chmod +x /app/entrypoint.sh

CMD ["/app/entrypoint.sh"]
