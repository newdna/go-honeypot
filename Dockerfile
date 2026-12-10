FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go test ./... && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /honeypot . && \
    mkdir -p /data/logs /data/certs

FROM scratch
COPY --from=build /honeypot /honeypot

# Named volumes inherit this ownership on first use, so non-root user can write.
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
EXPOSE 8080 8443
VOLUME ["/data"]
ENTRYPOINT ["/honeypot"]