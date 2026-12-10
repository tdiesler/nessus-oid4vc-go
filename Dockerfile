# The oid4vc binary with this project's config/: running the vault issuer
# by default (oid4vc server run), the check-in service (oid4vc checkin
# run), or the boarding gate service (oid4vc gate run).

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/oid4vc ./pkg/cmd/oid4vc && mkdir -p /out/nessus/workspace /out/nessus/.config

# use static-debian12:debug-nonroot if you need a shell
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /nessus
COPY --from=build /out/oid4vc /nessus/oid4vc
COPY --from=build --chown=nonroot:nonroot /out/nessus/ /nessus/
COPY config/ /nessus/config/
ENV NESSUS_OID4VC_HOME=/nessus
EXPOSE 9000
ENTRYPOINT ["/nessus/oid4vc"]
CMD ["server", "run"]
