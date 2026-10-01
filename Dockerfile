FROM docker.io/golang:1.26-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN apk add --no-cache git ca-certificates bash
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /checkmyip ./cmd/checkmyip

FROM docker.io/alpine:latest

EXPOSE 22/tcp 23/tcp 80/tcp 9090/tcp

VOLUME ["/opt/checkmyip/data"]

WORKDIR /opt/checkmyip/data
COPY --from=build /checkmyip /usr/local/bin/checkmyip
RUN apk add --no-cache ca-certificates tini

ENTRYPOINT ["/sbin/tini", "-s", "--"]

CMD ["/usr/local/bin/checkmyip"]
