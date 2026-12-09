# The vault issuer: the oid4vc binary serving the OID4VCI issuer and the
# OID4VP verifier (oid4vc server run), with this project's config/.

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/oid4vc ./pkg/cmd/oid4vc && mkdir -p /out/app/workspace /out/app/.config

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/oid4vc /app/oid4vc
COPY --from=build --chown=nonroot:nonroot /out/app/ /app/
COPY config/ /app/config/
ENV NESSUS_OID4VC_HOME=/app
EXPOSE 9000
ENTRYPOINT ["/app/oid4vc", "server", "run"]
