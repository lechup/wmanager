# The image of wmanager-server (docs/server.md). Built from the repository's top:
#   docker build -f server/Dockerfile -t wmanager-server .
# The program runs as an unprivileged user in a distroless image (no shell, no package manager).
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY verify/ verify/
COPY internal/ internal/
# The library of this release, built in (package library)
COPY library/ library/
COPY server/ server/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o /out/wmanager-server ./server/cmd/wmanager-server
# The folder of the files added with wmanager-sign add-file: the kit's volume files-data takes its owner from it
RUN mkdir -p -m 0700 /out/files

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/wmanager-server /usr/local/bin/wmanager-server
COPY --from=build --chown=nonroot:nonroot /out/files /var/lib/wmanager/files
USER nonroot:nonroot
ENV WMANAGER_LISTEN=:8080
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s CMD ["/usr/local/bin/wmanager-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/wmanager-server"]
CMD ["serve"]
