# syntax=docker/dockerfile:1

FROM golang:1.26.2-alpine AS build
ARG VERSION=0.6.0
ARG COMMIT=dev
ARG BUILD_DATE=unknown
ARG GOFIPS140=v1.0.0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN set -eu; \
	fips_build=true; \
	if [ -z "${GOFIPS140}" ] || [ "${GOFIPS140}" = "off" ]; then fips_build=false; fi; \
	LDFLAGS="-s -w \
	-X github.com/lilfrogdev/vulnfrog/internal/version.Version=${VERSION} \
	-X github.com/lilfrogdev/vulnfrog/internal/version.Commit=${COMMIT} \
	-X github.com/lilfrogdev/vulnfrog/internal/version.BuildDate=${BUILD_DATE} \
	-X github.com/lilfrogdev/vulnfrog/internal/version.FIPSBuild=${fips_build}"; \
	CGO_ENABLED=0 GOFIPS140="${GOFIPS140}" go build -trimpath -buildvcs=false -ldflags "${LDFLAGS}" -o /out/vulnfrog-hub ./cmd/hub; \
	CGO_ENABLED=0 GOFIPS140="${GOFIPS140}" go build -trimpath -buildvcs=false -ldflags "${LDFLAGS}" -o /out/vulnfrog ./cmd/vulnfrog; \
	mkdir -p /out/data && touch /out/data/.keep

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vulnfrog-hub /usr/local/bin/vulnfrog-hub
COPY --from=build /out/vulnfrog /usr/local/bin/vulnfrog
COPY --from=build --chown=nonroot:nonroot /out/data/ /data/
USER nonroot:nonroot
WORKDIR /data
EXPOSE 8080
ENV VULNFROG_DB_PATH=/data/vulnfrog.db \
	VULNFROG_LISTEN_ADDR=:8080
VOLUME ["/data"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/vulnfrog-hub"]
