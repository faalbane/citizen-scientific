# One image for hubs and volunteers:
#   docker run --rm -it -v csci:/data IMAGE work https://hub.example.org
#   docker run -d -p 8765:8765 -v hub:/data IMAGE hub serve /data/hub --host 0.0.0.0
FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.11.32 /uv /bin/uv
WORKDIR /src
COPY . .
RUN uv build --wheel --out-dir /dist

FROM python:3.13-slim
COPY --from=build /dist /dist
RUN pip install --no-cache-dir "$(ls /dist/*.whl)[hub]" && rm -r /dist \
    && useradd --uid 10001 --create-home csci && install -d -o csci /data
USER csci
ENV CSCI_HOME=/data/config CSCI_CACHE_DIR=/data/cache PYTHONUNBUFFERED=1
VOLUME /data
ENTRYPOINT ["csci"]
CMD ["--help"]
