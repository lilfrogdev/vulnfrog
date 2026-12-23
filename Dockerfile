# syntax=docker/dockerfile:1

FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
ARG VERSION=0.19.2
ARG COMMIT=dev
ARG SOURCE_DATE_EPOCH=0
ARG BUILD_DATE=
ARG GOFIPS140=v1.0.0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN set -eu; \
	fips_build=true; \
	if [ -z "${GOFIPS140}" ] || [ "${GOFIPS140}" = "off" ]; then fips_build=false; fi; \
	version="${VERSION:-0.19.2}"; \
	commit="${COMMIT:-dev}"; \
	epoch="${SOURCE_DATE_EPOCH:-0}"; \
	case "${epoch}" in \
		*[!0-9]*) echo "invalid SOURCE_DATE_EPOCH: ${epoch}" >&2; exit 1 ;; \
	esac; \
	epoch="$(printf '%s' "${epoch}" | sed 's/^0*\([0-9]\)/\1/')"; \
	build_date="${BUILD_DATE}"; \
	if [ -z "${build_date}" ]; then \
		build_date="$(date -u -d "@${epoch}" +%Y-%m-%dT%H:%M:%SZ)"; \
		if [ -z "${build_date}" ]; then echo "failed to convert SOURCE_DATE_EPOCH=${epoch} to UTC BUILD_DATE" >&2; exit 1; fi; \
	fi; \
	LDFLAGS="-s -w \
	-X github.com/lilfrogdev/vulnfrog/internal/version.Version=${version} \
	-X github.com/lilfrogdev/vulnfrog/internal/version.Commit=${commit} \
	-X github.com/lilfrogdev/vulnfrog/internal/version.BuildDate=${build_date} \
	-X github.com/lilfrogdev/vulnfrog/internal/version.FIPSBuild=${fips_build}"; \
	CGO_ENABLED=0 GOFIPS140="${GOFIPS140}" go build -trimpath -buildvcs=false -ldflags "${LDFLAGS}" -o /out/vulnfrog ./cmd/vulnfrog; \
	mkdir -p /out/data && touch /out/data/.keep

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/vulnfrog /vulnfrog
COPY --from=build --chown=65532:65532 /out/data/ /data/
USER 65532:65532
WORKDIR /data
EXPOSE 8080
ENV VULNFROG_DB_PATH=/data/vulnfrog.db \
	VULNFROG_LISTEN_ADDR=:8080
VOLUME ["/data"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/vulnfrog", "serve"]
