# op-gateway: the Go server plus the official 1Password CLI it shells out to.
FROM docker.io/library/golang:1.26.12-alpine3.24@sha256:331a6c8bb44067c328e5bf9b1dece056b1583432ece8f14fd160166c12fc98ef AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/op-gateway .

FROM docker.io/1password/op:2.43.0@sha256:8e751969bdf5aa4e809486b1c49f5aff7ef342e0e4eabe7abbfc233c22543524
COPY --from=build /out/op-gateway /usr/local/bin/op-gateway
USER opuser
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/op-gateway"]
