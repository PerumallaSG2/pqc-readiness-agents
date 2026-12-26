# The gateway talks plain HTTP to the services, so it must share a network namespace with them. On Linux:
#   docker build -t pqgate gateway
#   docker run --network host -v "$PWD/pqc:/config:ro" pqgate
# It runs as user 65532, which must be able to read the certificate and key in /config.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pqgate .

FROM scratch
# Only needed for an https:// upstream on another machine.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /pqgate /pqgate
USER 65532:65532
ENTRYPOINT ["/pqgate"]
CMD ["-config", "/config/gateway.json"]
