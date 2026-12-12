# CheckMyIP

A Telnet, SSH, and HTTP service that returns the connecting client's public IP address as JSON.

## Use the public service

```sh
telnet telnetmyip.com
ssh sshmyip.com
curl telnetmyip.com
```

The SSH service allows unauthenticated sessions. If your SSH client requires a username, any username is accepted. To select an address family, use `ipv4.telnetmyip.com` or `ipv6.telnetmyip.com`.

The SSH endpoint supports hybrid post-quantum key exchange using `mlkem768x25519-sha256` when the client supports and selects it. It offers RSA, Ed25519, ECDSA, ML-DSA, and hybrid ML-DSA-44/Ed25519 host keys; the client selects a mutually supported algorithm. Telnet and HTTP are not encrypted.

HTTP responses include `ip`, `family`, `port`, `protocol`, `hostname`, `request`, `version`, and `website` fields. When deployed behind a trusted proxy, the first valid client IP is taken from these headers in order: `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, and `X-Client-IP`. Only trust these headers when the proxy overwrites or sanitizes them.

Prometheus metrics are available at `/metrics` on a separate listener, enabled by default on TCP port 9090. Set `CHECKMYIP_METRICS_PORT` or use `-metrics-port` to change the port. Disable the listener with `CHECKMYIP_METRICS_ENABLED=false` or `-metrics-enabled=false`; `-metrics-addr` can bind it to a specific interface. Metrics include `checkmyip_requests_total` by protocol, `checkmyip_requests_by_ip_total` by client IP, and `checkmyip_requests_by_ip_protocol_total` by both. The service also continues to write each lookup to its daily log; Prometheus scrapes and stores the cumulative counters. IP labels create one time series per observed IP, so account for that cardinality in your Prometheus retention and capacity settings.

The Go client is available from the `client` package:

```go
lookup := client.NewClient()
result, err := lookup.Get()
if err != nil {
  log.Fatal(err)
}
fmt.Println(result.IP)
```

Import `github.com/luisbandalap/checkmyip/client` and `fmt` to use the example.

## Build and run

Requires Go 1.27 or later.

```sh
go build -o checkmyip ./cmd/checkmyip
./checkmyip
```

By default the service listens on TCP ports 2222 (SSH), 2323 (Telnet), and 8080 (HTTP). Set `CHECKMYIP_SSH_PORT`, `CHECKMYIP_TELNET_PORT`, or `CHECKMYIP_HTTP_PORT` to configure ports through the environment, or use the corresponding command-line flags:

```sh
./checkmyip -ssh-port 2223 -telnet-port 2324 -http-port 8081
```

Command-line port flags override environment values. Use `-ssh-addr`, `-telnet-addr`, or `-http-addr` to bind a listener to a specific interface and port; these address flags take precedence over the port settings.

Set `RESPONSE_WEBSITE_URL` or use `-response-website-url` to configure the `website` field in JSON responses. The flag overrides the environment variable; the default is `https://github.com/luisbandalap/checkmyip`.

The server stores SSH host keys as `id_*` and writes daily logs under `logs/` in its working directory. It preserves an existing `id_rsa` key and generates missing keys. Keep the keys and logs persistent and writable when running as a service. Clients may need to trust a newly selected host key. ML-DSA host keys require Go's ML-DSA support and are incompatible with the FIPS 140-3 Go Cryptographic Module v1.0.0.

## Docker

```sh
docker build -t checkmyip .
docker run --rm -p 2222:2222 -p 2323:2323 -p 8080:8080 -p 9090:9090 \
  -v checkmyip-data:/opt/checkmyip/data checkmyip
```

The runtime image is distroless and does not include a shell. The data volume stores the SSH host key and logs.

## Development

```sh
go test ./...
go vet ./...
```

The SonarQube workflow generates and imports Go test execution and coverage reports during analysis.

Contributions and issue reports are welcome at [GitHub](https://github.com/luisbandalap/checkmyip).