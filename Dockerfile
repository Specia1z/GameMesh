FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/lanmeshd ./cmd/lanmeshd && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/lanmesh-relay ./cmd/lanmesh-relay

FROM alpine:3.21 AS runtime
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10001 lanmesh
USER 10001

FROM runtime AS api
COPY --from=build /out/lanmeshd /usr/local/bin/lanmeshd
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/lanmeshd"]

FROM runtime AS relay
COPY --from=build /out/lanmesh-relay /usr/local/bin/lanmesh-relay
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/lanmesh-relay"]
