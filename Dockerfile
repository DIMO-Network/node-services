# syntax=docker/dockerfile:1
# One build stage compiles every service; each image is a target of this file.
# Build them all with `docker buildx bake` (see docker-bake.hcl).

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
# Static binaries.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ \
      ./dauth/cmd/dauth ./vt/cmd/vt \
      ./did-directory/cmd/did-directory ./did-directory/cmd/org-host ./did-directory/cmd/dimocli \
      ./relay/cmd/node-relay
# DuckDB needs cgo. Stripped like the static ones: about 52 MB of DWARF and symbol
# tables each. Extensions resolve against .dynsym, which -s keeps.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/ ./dq/cmd/dq ./din/cmd/din
# Each DuckDB service ships its extensions, so nothing is downloaded at run time.
RUN /out/din install-duckdb-extensions /duckdb-extensions
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run ./dq/internal/service/duck/installext -dir /duckdb/extensions

FROM gcr.io/distroless/static-debian13:nonroot AS dauth
WORKDIR /
LABEL maintainer="DIMO <hello@dimo.zone>"
USER nonroot:nonroot
COPY --from=build /out/dauth /dauth
EXPOSE 8080 8081
ENTRYPOINT ["/dauth"]

FROM gcr.io/distroless/static-debian13:nonroot AS vt
WORKDIR /
LABEL maintainer="DIMO <hello@dimo.zone>"
USER nonroot:nonroot
ENV HOME=/tmp
COPY --from=build --chown=nonroot:nonroot /out/vt /app
EXPOSE 8080 8888
ENTRYPOINT ["/app"]

FROM gcr.io/distroless/cc-debian13:nonroot AS dq
WORKDIR /
LABEL maintainer="DIMO <hello@dimo.zone>"
USER nonroot:nonroot
COPY --from=build --chown=nonroot:nonroot /out/dq /dq
COPY --from=build --chown=nonroot:nonroot /duckdb/extensions /duckdb/extensions
ENV DUCKDB_EXTENSION_DIR=/duckdb/extensions
EXPOSE 8080 8888
ENTRYPOINT ["/dq"]

FROM gcr.io/distroless/cc-debian13:nonroot AS din
WORKDIR /
LABEL maintainer="DIMO <hello@dimo.zone>"
USER nonroot:nonroot
COPY --from=build --chown=nonroot:nonroot /out/din /din
COPY --from=build --chown=nonroot:nonroot /duckdb-extensions /duckdb-extensions
ENV DUCKDB_EXTENSION_DIR=/duckdb-extensions
EXPOSE 9443 9442 8080
ENTRYPOINT ["/din"]

FROM gcr.io/distroless/static-debian13:nonroot AS did-directory
WORKDIR /
LABEL maintainer="DIMO <hello@dimo.zone>"
USER nonroot:nonroot
COPY --from=build /out/did-directory /usr/local/bin/directory
EXPOSE 8080 8888
ENTRYPOINT ["/usr/local/bin/directory"]
CMD ["-settings", "/config/settings.yaml"]

# dimo-node's identity job runs `sh -c "mkdir … && cp …"` in this image, so it
# keeps a shell: debug-nonroot is distroless plus busybox (sh, cp, mkdir on PATH).
FROM gcr.io/distroless/static-debian13:debug-nonroot AS dimocli
WORKDIR /
LABEL maintainer="DIMO <hello@dimo.zone>"
USER nonroot:nonroot
COPY --from=build /out/dimocli /usr/local/bin/dimocli
ENTRYPOINT ["/usr/local/bin/dimocli"]

FROM gcr.io/distroless/static-debian13:nonroot AS org-host
WORKDIR /
LABEL maintainer="DIMO <hello@dimo.zone>"
USER nonroot:nonroot
COPY --from=build /out/org-host /usr/local/bin/org-host
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/org-host"]
CMD ["-settings", "/config/org-host.yaml"]

FROM gcr.io/distroless/static-debian13:nonroot AS node-relay
WORKDIR /
LABEL maintainer="DIMO <hello@dimo.zone>"
USER nonroot:nonroot
COPY --from=build /out/node-relay /node-relay
EXPOSE 8080 8888
ENTRYPOINT ["/node-relay"]
