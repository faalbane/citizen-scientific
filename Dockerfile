# One image for hubs and volunteers, for Intel and ARM processors:
#   docker run --rm -it -v csci:/data ghcr.io/faalbane/citizen-scientific work https://hub.example.org
#   docker run -d -p 127.0.0.1:8765:8765 -v hub:/data ghcr.io/faalbane/citizen-scientific hub serve /data/hub --host 0.0.0.0
# For a hub that others can reach, use deploy/compose.yaml.
FROM python:3.13-slim AS build
RUN pip install --no-cache-dir uv==0.14.0
COPY . /src
RUN python /src/tools/assemble_release.py /release

# The release workflow puts the files that it has already built and tested in the place of this stage.
FROM scratch AS release
COPY --from=build /release /

FROM python:3.13-slim
LABEL org.opencontainers.image.source="https://github.com/faalbane/citizen-scientific" \
      org.opencontainers.image.description="Volunteer computing whose results anyone can check: hub and volunteer" \
      org.opencontainers.image.licenses="MIT"
# With the versions of other packages with which this version was tested.
RUN --mount=type=bind,from=release,target=/release \
    pip install --no-cache-dir --constraint /release/constraints.txt "$(ls /release/*.whl)[hub]" \
    && useradd --uid 10001 --create-home csci && install -d -o csci /data
USER csci
ENV CSCI_HOME=/data/config CSCI_CACHE_DIR=/data/cache
VOLUME /data
ENTRYPOINT ["csci"]
CMD ["--help"]
