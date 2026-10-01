package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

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
		Forked:    "https://github.com/packetsar/checkmyip",
	}

	var decoded map[string]string
	if err := json.Unmarshal([]byte(marshalResponse(info)), &decoded); err != nil {
		t.Fatalf("marshalResponse returned invalid JSON: %v", err)
	}
	if decoded["ip"] != info.IP || decoded["protocol"] != info.Protocol || decoded["version"] != version {
		t.Errorf("response fields = %#v", decoded)
	}
	if !strings.Contains(marshalResponse(info), "forked-from") {
		t.Error("response is missing the forked-from field")
	}
}

func TestNewRequestID(t *testing.T) {
	id := newRequestID()
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		t.Errorf("newRequestID() = %q, want UUID format", id)
	}
}

func TestListenPortConfiguration(t *testing.T) {
	t.Setenv("CHECKMYIP_HTTP_PORT", "8080")
	if got := envOrDefault("CHECKMYIP_HTTP_PORT", "80"); got != "8080" {
		t.Errorf("envOrDefault() = %q, want 8080", got)
	}
	if got := envOrDefault("CHECKMYIP_TELNET_PORT", "23"); got != "23" {
		t.Errorf("envOrDefault() = %q, want default 23", got)
	}
	if got := resolveListenAddress("", "2222"); got != ":2222" {
		t.Errorf("resolveListenAddress() = %q, want :2222", got)
	}
	if got := resolveListenAddress("127.0.0.1:2200", "22"); got != "127.0.0.1:2200" {
		t.Errorf("explicit bind address = %q, want 127.0.0.1:2200", got)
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
