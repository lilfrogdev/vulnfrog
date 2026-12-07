# syntax=docker/dockerfile:1

FROM node:22-alpine AS web
RUN npm install -g pnpm@11.17.0
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src ./src
RUN pnpm build

FROM golang:1.26-alpine AS build
ARG VERSION=0.1.0
ARG COMMIT=dev
ARG BUILD_DATE=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web/embed.go ./web/embed.go
COPY --from=web /src/web/dist ./web/dist
RUN set -eu; \
	hub=./cmd/hub; \
	if [ ! -d "$$hub" ] && [ -d ./cmd/vulnfrog-hub ]; then hub=./cmd/vulnfrog-hub; fi; \
	CGO_ENABLED=0 go build -trimpath -buildvcs=false \
	-ldflags "-s -w \
	-X github.com/lilfrogdev/vulnfrog/internal/version.Version=${VERSION} \
	-X github.com/lilfrogdev/vulnfrog/internal/version.Commit=${COMMIT} \
	-X github.com/lilfrogdev/vulnfrog/internal/version.BuildDate=${BUILD_DATE}" \
	-o /out/vulnfrog-hub "$$hub" \
	&& mkdir -p /out/data \
	&& touch /out/data/.keep

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/vulnfrog-hub /usr/local/bin/vulnfrog-hub
COPY --from=build --chown=nonroot:nonroot /out/data/ /data/
USER nonroot:nonroot
WORKDIR /data
EXPOSE 8080
ENV VULNFROG_DB_PATH=/data/vulnfrog.db \
	VULNFROG_LISTEN_ADDR=:8080
VOLUME ["/data"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/vulnfrog-hub"]
