FROM docker.io/golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN apk add --no-cache git ca-certificates bash
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /checkmyip ./cmd/checkmyip

FROM gcr.io/distroless/static-debian13:latest

EXPOSE 2222/tcp 2323/tcp 8080/tcp 9090/tcp

VOLUME ["/opt/checkmyip/data"]

WORKDIR /opt/checkmyip/data
COPY --from=build /checkmyip /usr/local/bin/checkmyip

ENTRYPOINT ["/usr/local/bin/checkmyip"]
