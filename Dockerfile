# syntax=docker/dockerfile:1

# --- build -------------------------------------------------------------------
# Pinned to BUILDPLATFORM so the compiler runs natively and cross-compiles,
# rather than running the whole toolchain under emulation. Building an amd64
# image from an arm64 machine then costs seconds instead of minutes.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build

WORKDIR /src

# Dependencies first: this layer is cached until go.mod/go.sum actually change.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

ARG TARGETOS=linux
ARG TARGETARCH=amd64

# CGO_ENABLED=0 is what modernc.org/sqlite buys us: a fully static binary with
# no libc to carry into the runtime image.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/fdrop .

# --- runtime -----------------------------------------------------------------
# Nothing but the binary. The build above is fully static (CGO_ENABLED=0), so
# there is no libc, no shell and no package manager to carry along — and
# nothing for an attacker to reach for if the process is ever breached.
#
# What scratch does not provide, and why that is fine here: no CA bundle
# (fdrop makes no outbound TLS calls), no timezone database (logs are UTC),
# and no /etc/passwd, which is why any USER override has to be numeric.
FROM scratch

COPY --from=build /out/fdrop /fdrop

# No USER line, so this runs as uid 0 inside the container.
#
# That is a deliberate trade. With a bind mount, the host directory's ownership
# passes straight through, so a non-root container user cannot create anything
# under a directory owned by whoever ran `docker compose up` — the service
# fails to start until someone chowns it. Defaulting to uid 0 means `docker run
# -v ./data:/data` simply works.
#
# The blast radius is small: this image holds one static binary and nothing
# else. No shell, no package manager, no libc, and the process never execs
# anything. To run unprivileged anyway, chown the data directory to a uid and
# pass that uid to Docker:
#
#     sudo chown -R 65532:65532 ./data
#     docker run --user 65532:65532 -v ./data:/data ...
#
# The published port decides exposure for a container, so binding all
# interfaces inside it is correct; the bare binary still defaults to loopback.
ENV FDROP_DATA_DIR=/data \
    FDROP_BIND=0.0.0.0
VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/fdrop"]
