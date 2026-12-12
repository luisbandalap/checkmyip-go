package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/crypto/ssh"
)

func TestSSHKeyExchange(t *testing.T) {
	t.Chdir(t.TempDir())
	hostKeys, err := loadHostKeys()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name         string
		keyExchanges []string
		want         string
		hostKey      string
		keyIndex     int
		pty          bool
	}{
		{name: "rsa-sha256", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoRSASHA256},
		{name: "post-quantum only", keyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}, want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoRSASHA256},
		{name: "classical fallback", keyExchanges: []string{ssh.KeyExchangeCurve25519}, want: ssh.KeyExchangeCurve25519, hostKey: ssh.KeyAlgoRSASHA256},
		{name: "terminal", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoRSASHA256, pty: true},
		{name: "rsa-sha512", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoRSASHA512},
		{name: "ed25519", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoED25519, keyIndex: 1},
		{name: "ecdsa-256", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoECDSA256, keyIndex: 2},
		{name: "ecdsa-384", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoECDSA384, keyIndex: 3},
		{name: "ecdsa-521", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoECDSA521, keyIndex: 4},
		{name: "mldsa44", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoMLDSA44, keyIndex: 5},
		{name: "mldsa65", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoMLDSA65, keyIndex: 6},
		{name: "mldsa87", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoMLDSA87, keyIndex: 7},
		{name: "mldsa44-ed25519", want: ssh.KeyExchangeMLKEM768X25519, hostKey: ssh.KeyAlgoMLDSA44Ed25519, keyIndex: 8},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					return
				}
				handleSSH(conn, hostKeys)
			}()
			defer func() {
				_ = listener.Close()
				<-done
			}()

			client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
				Config:            ssh.Config{KeyExchanges: test.keyExchanges},
				User:              "test",
				HostKeyAlgorithms: []string{test.hostKey},
				HostKeyCallback:   ssh.FixedHostKey(hostKeys[test.keyIndex].PublicKey()),
				Timeout:           10 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			metadata, ok := client.Conn.(ssh.AlgorithmsConnMetadata)
			if !ok {
				t.Fatal("SSH client does not expose negotiated algorithms")
			}
			if got := metadata.Algorithms().KeyExchange; got != test.want {
				t.Errorf("negotiated key exchange = %q, want %q", got, test.want)
			}
			if got := metadata.Algorithms().HostKey; got != test.hostKey {
				t.Errorf("negotiated host key = %q, want %q", got, test.hostKey)
			}
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			if test.pty {
				if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
					t.Fatal(err)
				}
			}
			output, err := session.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := session.Shell(); err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(output)
			if err != nil {
				t.Fatal(err)
			}
			if err := session.Wait(); err != nil {
				t.Fatalf("SSH session failed: %v", err)
			}
			if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				t.Fatalf("SSH connection closed before client shutdown: %v", err)
			}
			text := string(body)
			if test.pty && (strings.Contains(strings.ReplaceAll(text, "\r\n", ""), "\n") || !strings.Contains(text, "\r\n")) {
				t.Errorf("terminal output contains incorrect line endings: %q", text)
			}
			if !test.pty && strings.Contains(text, "\r") {
				t.Errorf("non-terminal output contains carriage returns: %q", text)
			}
			var info response
			if err := json.Unmarshal(body, &info); err != nil {
				t.Fatal(err)
			}
			if info.IP != "127.0.0.1" || info.Protocol != "ssh" {
				t.Errorf("SSH response = %+v", info)
			}
		})
	}
}

func TestHostKeysPersist(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	legacy := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	if err := os.WriteFile("id_rsa", legacy, 0600); err != nil {
		t.Fatal(err)
	}
	keys, err := loadHostKeys()
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{"id_rsa", "id_ed25519", "id_ecdsa_256", "id_ecdsa_384", "id_ecdsa_521", "id_mldsa44", "id_mldsa65", "id_mldsa87", "id_mldsa44_ed25519"}
	if len(keys) != len(paths) {
		t.Fatalf("generated %d keys, want %d", len(keys), len(paths))
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0077 != 0 {
			t.Errorf("%s is accessible to other users: %v", path, info.Mode())
		}
	}
	persisted, err := loadHostKeys()
	if err != nil {
		t.Fatal(err)
	}
	for i := range keys {
		if !bytes.Equal(keys[i].PublicKey().Marshal(), persisted[i].PublicKey().Marshal()) {
			t.Errorf("host key %s changed after reload", paths[i])
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "id_rsa"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, legacy) {
		t.Error("existing RSA key was modified")
	}
	if err := os.WriteFile("id_ed25519", legacy, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadHostKeys(); err == nil {
		t.Fatal("accepted an RSA key in the Ed25519 key file")
	}
	data, err = os.ReadFile("id_ed25519")
	if err != nil || !bytes.Equal(data, legacy) {
		t.Fatalf("wrong-type key was modified: %v", err)
	}
}

func TestIPFamily(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want string
	}{
		{name: "IPv4", ip: "203.0.113.10", want: "ipv4"},
		{name: "IPv6", ip: "2001:db8::1", want: "ipv6"},
		{name: "invalid", ip: "not-an-ip", want: "undefined"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ipFamily(net.ParseIP(test.ip)); got != test.want {
				t.Errorf("ipFamily(%q) = %q, want %q", test.ip, got, test.want)
			}
		})
	}
}

func TestHTTPForwardedClientIP(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go handleHTTP(serverConn)

	if _, err := io.WriteString(clientConn, "GET / HTTP/1.1\r\nHost: checkmyip\r\nX-Forwarded-For: 203.0.113.10, 172.20.0.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	httpResponse, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer httpResponse.Body.Close()

	var info response
	if err := json.NewDecoder(httpResponse.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info.IP != "203.0.113.10" {
		t.Errorf("IP = %q, want forwarded client IP", info.IP)
	}
	if strings.Contains(info.Comment, "172.20.0.1") || !strings.Contains(info.Comment, info.IP) {
		t.Errorf("comment = %q, want it to contain forwarded client IP %q and not proxy IP", info.Comment, info.IP)
	}
}

func TestClientIPFromHeaders(t *testing.T) {
	tests := []struct {
		name    string
		headers http.Header
		want    string
	}{
		{
			name:    "Forwarded",
			headers: http.Header{"Forwarded": []string{`for=203.0.113.11;proto=https, for=172.20.0.1`}},
			want:    "203.0.113.11",
		},
		{
			name:    "Forwarded IPv6 with port",
			headers: http.Header{"Forwarded": []string{`for="[2001:db8::1]:443";proto=https`}},
			want:    "2001:db8::1",
		},
		{
			name:    "X-Real-IP",
			headers: http.Header{"X-Real-Ip": []string{"203.0.113.12"}},
			want:    "203.0.113.12",
		},
		{
			name:    "CF-Connecting-IP",
			headers: http.Header{"Cf-Connecting-Ip": []string{"203.0.113.13"}},
			want:    "203.0.113.13",
		},
		{
			name:    "True-Client-IP",
			headers: http.Header{"True-Client-Ip": []string{"203.0.113.14"}},
			want:    "203.0.113.14",
		},
		{
			name:    "X-Client-IP",
			headers: http.Header{"X-Client-Ip": []string{"203.0.113.15"}},
			want:    "203.0.113.15",
		},
		{
			name: "X-Forwarded-For takes precedence",
			headers: http.Header{
				"X-Forwarded-For": []string{"203.0.113.10, 172.20.0.1"},
				"X-Real-Ip":       []string{"203.0.113.12"},
			},
			want: "203.0.113.10",
		},
		{
			name: "invalid header falls back",
			headers: http.Header{
				"Forwarded": []string{"for=unknown"},
				"X-Real-Ip": []string{"203.0.113.12"},
			},
			want: "203.0.113.12",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := clientIPFromHeaders(test.headers); got == nil || got.String() != test.want {
				t.Errorf("clientIPFromHeaders() = %v, want %q", got, test.want)
			}
		})
	}
}

func TestMarshalResponse(t *testing.T) {
	info := response{
		Comment:   "##     Your IP Address is 203.0.113.10 (12345)     ##",
		Family:    "ipv4",
		IP:        "203.0.113.10",
		Port:      "12345",
		Protocol:  "telnet",
		Hostname:  "client.example",
		RequestID: "request-id",
		Version:   version,
		Website:   "https://github.com/luisbandalap/checkmyip",
	}

	var decoded map[string]string
	if err := json.Unmarshal([]byte(marshalResponse(info)), &decoded); err != nil {
		t.Fatalf("marshalResponse returned invalid JSON: %v", err)
	}
	if decoded["ip"] != info.IP || decoded["protocol"] != info.Protocol || decoded["version"] != version {
		t.Errorf("response fields = %#v", decoded)
	}
	if decoded["website"] != info.Website {
		t.Errorf("website = %q, want %q", decoded["website"], info.Website)
	}
}

func TestWebsiteServerProcess(t *testing.T) {
	if os.Getenv("CHECKMYIP_TEST_WEBSITE_SERVER") != "1" {
		return
	}
	os.Args = append([]string{os.Args[0]}, flag.Args()...)
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	main()
}

func TestWebsiteConfiguration(t *testing.T) {
	tests := []struct {
		name string
		env  string
		args []string
		want string
	}{
		{name: "default", want: "https://github.com/luisbandalap/checkmyip"},
		{name: "environment", env: "https://env.example", want: "https://env.example"},
		{name: "flag overrides environment", env: "https://env.example", args: []string{"-response-website-url=https://flag.example"}, want: "https://flag.example"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("RESPONSE_WEBSITE_URL", test.env)
			t.Setenv("CHECKMYIP_TEST_WEBSITE_SERVER", "1")
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			args := []string{"-test.run=^TestWebsiteServerProcess$", "--", "-ssh-addr=127.0.0.1:0", "-telnet-addr=127.0.0.1:0", "-http-addr=127.0.0.1:0", "-metrics-enabled=false"}
			cmd := exec.CommandContext(ctx, os.Args[0], append(args, test.args...)...)
			cmd.Dir = t.TempDir()
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}()

			var address string
			scanner := bufio.NewScanner(stdout)
			for scanner.Scan() {
				if _, value, ok := strings.Cut(scanner.Text(), "Listening for http on "); ok {
					address = value
					break
				}
			}
			if address == "" {
				t.Fatalf("HTTP listener not started: %v", scanner.Err())
			}
			client := &http.Client{Timeout: 5 * time.Second}
			resp, err := client.Get("http://" + address)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var info response
			if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
				t.Fatal(err)
			}
			if info.Website != test.want {
				t.Errorf("website = %q, want %q", info.Website, test.want)
			}
		})
	}
}

func TestNewRequestID(t *testing.T) {
	id := newRequestID()
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		t.Errorf("newRequestID() = %q, want UUID format", id)
	}
}

func TestListenPortConfiguration(t *testing.T) {
	t.Setenv("CHECKMYIP_HTTP_PORT", "18080")
	if got := envOrDefault("CHECKMYIP_HTTP_PORT", "8080"); got != "18080" {
		t.Errorf("envOrDefault() = %q, want 18080", got)
	}
	t.Setenv("CHECKMYIP_TELNET_PORT", "")
	if got := envOrDefault("CHECKMYIP_TELNET_PORT", "2323"); got != "2323" {
		t.Errorf("envOrDefault() = %q, want default 2323", got)
	}
	if got := resolveListenAddress("", "2222"); got != ":2222" {
		t.Errorf("resolveListenAddress() = %q, want :2222", got)
	}
	if got := resolveListenAddress("127.0.0.1:2200", "22"); got != "127.0.0.1:2200" {
		t.Errorf("explicit bind address = %q, want 127.0.0.1:2200", got)
	}
}

func TestDefaultListenPorts(t *testing.T) {
	t.Setenv("CHECKMYIP_TEST_WEBSITE_SERVER", "1")
	t.Setenv("CHECKMYIP_SSH_PORT", "")
	t.Setenv("CHECKMYIP_TELNET_PORT", "")
	t.Setenv("CHECKMYIP_HTTP_PORT", "")
	t.Setenv("CHECKMYIP_METRICS_ENABLED", "")
	cmd := exec.Command(os.Args[0], "-test.run=^TestWebsiteServerProcess$", "--", "-help")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("server help: %v\n%s", err, output)
	}
	for _, description := range []string{
		`SSH listen port (default "2222")`,
		`Telnet listen port (default "2323")`,
		`HTTP listen port (default "8080")`,
	} {
		if !strings.Contains(string(output), description) {
			t.Errorf("server help missing %q:\n%s", description, output)
		}
	}
}

func TestMetricsEnabledConfiguration(t *testing.T) {
	t.Setenv("CHECKMYIP_METRICS_ENABLED", "false")
	enabled, err := envBoolOrDefault("CHECKMYIP_METRICS_ENABLED", true)
	if err != nil || enabled {
		t.Errorf("disabled env setting = %t, %v; want false, nil", enabled, err)
	}
	t.Setenv("CHECKMYIP_METRICS_ENABLED", "true")
	enabled, err = envBoolOrDefault("CHECKMYIP_METRICS_ENABLED", false)
	if err != nil || !enabled {
		t.Errorf("enabled env setting = %t, %v; want true, nil", enabled, err)
	}
	t.Setenv("CHECKMYIP_METRICS_ENABLED", "invalid")
	if _, err := envBoolOrDefault("CHECKMYIP_METRICS_ENABLED", true); err == nil {
		t.Error("invalid metrics enabled setting was accepted")
	}
}

func TestRequestMetrics(t *testing.T) {
	requestMetrics := newRequestMetrics()
	request := response{IP: "203.0.113.7", Protocol: "telnet"}
	requestMetrics.record(request)
	requestMetrics.record(request)
	requestMetrics.record(response{IP: request.IP, Protocol: "http"})

	if got := testutil.ToFloat64(requestMetrics.requestsByProtocol.WithLabelValues("telnet")); got != 2 {
		t.Errorf("telnet request count = %v, want 2", got)
	}
	if got := testutil.ToFloat64(requestMetrics.requestsByIP.WithLabelValues(request.IP)); got != 3 {
		t.Errorf("IP request count = %v, want 3", got)
	}
	if got := testutil.ToFloat64(requestMetrics.requestsByIPAndProto.WithLabelValues(request.IP, "http")); got != 1 {
		t.Errorf("HTTP request count for IP = %v, want 1", got)
	}
	requestMetrics.enabled = false
	requestMetrics.record(response{IP: request.IP, Protocol: "ssh"})
	if got := testutil.ToFloat64(requestMetrics.requestsByProtocol.WithLabelValues("ssh")); got != 0 {
		t.Errorf("disabled SSH request count = %v, want 0", got)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	metrics.record(response{IP: "192.0.2.45", Protocol: "metrics-test"})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &http.Server{Handler: metrics.handler()}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	response, err := http.Get("http://" + listener.Addr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("metrics status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	for _, sample := range []string{
		`checkmyip_requests_total{protocol="metrics-test"} 1`,
		`checkmyip_requests_by_ip_total{ip="192.0.2.45"} 1`,
		`checkmyip_requests_by_ip_protocol_total{ip="192.0.2.45",protocol="metrics-test"} 1`,
	} {
		if !strings.Contains(string(body), sample) {
			t.Errorf("metrics response missing sample %q", sample)
		}
	}
}
