# op-gateway: the Go server plus the official 1Password CLI it shells out to.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/op-gateway .

FROM 1password/op:2
COPY --from=build /out/op-gateway /usr/local/bin/op-gateway
USER opuser
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/op-gateway"]
