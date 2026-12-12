package main

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const version = "v1.4.1"

const defaultWebsiteURL = "https://github.com/luisbandalap/checkmyip"

type response struct {
	Comment   string `json:"comment"`
	Family    string `json:"family"`
	IP        string `json:"ip"`
	Port      string `json:"port"`
	Protocol  string `json:"protocol"`
	Hostname  string `json:"hostname"`
	RequestID string `json:"request"`
	Version   string `json:"version"`
	Website   string `json:"website"`
}

type listenerConfig struct {
	address     string
	name        string
	handler     func(net.Conn)
	httpHandler http.Handler
}

var (
	logMu      sync.Mutex
	websiteURL = defaultWebsiteURL
)

func main() {
	metricsEnabledDefault, err := envBoolOrDefault("CHECKMYIP_METRICS_ENABLED", true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid metrics configuration: %v\n", err)
		os.Exit(2)
	}
	sshPort := flag.String("ssh-port", envOrDefault("CHECKMYIP_SSH_PORT", "2222"), "SSH listen port")
	telnetPort := flag.String("telnet-port", envOrDefault("CHECKMYIP_TELNET_PORT", "2323"), "Telnet listen port")
	httpPort := flag.String("http-port", envOrDefault("CHECKMYIP_HTTP_PORT", "8080"), "HTTP listen port")
	metricsPort := flag.String("metrics-port", envOrDefault("CHECKMYIP_METRICS_PORT", "9090"), "Prometheus metrics listen port")
	metricsEnabled := flag.Bool("metrics-enabled", metricsEnabledDefault, "Enable the Prometheus metrics listener")
	sshAddr := flag.String("ssh-addr", "", "SSH bind address; overrides -ssh-port")
	telnetAddr := flag.String("telnet-addr", "", "Telnet bind address; overrides -telnet-port")
	httpAddr := flag.String("http-addr", "", "HTTP bind address; overrides -http-port")
	metricsAddr := flag.String("metrics-addr", "", "Metrics bind address; overrides -metrics-port")
	responseWebsiteURL := flag.String("response-website-url", envOrDefault("RESPONSE_WEBSITE_URL", defaultWebsiteURL), "Website URL included in JSON responses")
	flag.Parse()
	metrics.enabled = *metricsEnabled
	websiteURL = *responseWebsiteURL

	sshKey, err := loadHostKey("id_rsa")
	if err != nil {
		fmt.Fprintf(os.Stderr, "load SSH host key: %v\n", err)
		os.Exit(1)
	}

	listeners := []listenerConfig{
		{address: resolveListenAddress(*sshAddr, *sshPort), name: "ssh", handler: func(conn net.Conn) { handleSSH(conn, sshKey) }},
		{address: resolveListenAddress(*telnetAddr, *telnetPort), name: "telnet", handler: func(conn net.Conn) { handleTelnet(conn, "telnet") }},
		{address: resolveListenAddress(*httpAddr, *httpPort), name: "http", handler: handleHTTP},
	}
	if *metricsEnabled {
		listeners = append(listeners, listenerConfig{
			address:     resolveListenAddress(*metricsAddr, *metricsPort),
			name:        "metrics",
			httpHandler: metrics.handler(),
		})
	}

	for i := range listeners {
		listener, err := net.Listen("tcp", listeners[i].address)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen on %s: %v\n", listeners[i].address, err)
			os.Exit(1)
		}
		listeners[i].address = listener.Addr().String()
		if listeners[i].httpHandler != nil {
			go serveHTTP(listener, listeners[i].name, listeners[i].httpHandler)
		} else {
			go serve(listener, listeners[i].name, listeners[i].handler)
		}
	}

	for _, listener := range listeners {
		logEvent("Listening for %s on %s", listener.name, listener.address)
	}
	select {}
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func envBoolOrDefault(name string, fallback bool) (bool, error) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	enabled, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean: %w", name, err)
	}
	return enabled, nil
}

func resolveListenAddress(address, port string) string {
	if address != "" {
		return address
	}
	return net.JoinHostPort("", port)
}

func serve(listener net.Listener, name string, handler func(net.Conn)) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			logEvent("Listener %s stopped: %v", name, err)
			return
		}
		go handler(conn)
	}
}

func serveHTTP(listener net.Listener, name string, handler http.Handler) {
	server := &http.Server{Handler: handler}
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logEvent("Listener %s stopped: %v", name, err)
	}
}

func handleTelnet(conn net.Conn, protocol string) {
	defer conn.Close()
	info := requestInfo(conn, protocol)
	logRequest(info)
	writeJSON(conn, info)
}

func handleHTTP(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			info := requestInfo(conn, "http-telnet")
			logRequest(info)
			writeJSON(conn, info)
		}
		return
	}
	_ = request.Body.Close()
	_ = conn.SetReadDeadline(time.Time{})

	if request.Method != http.MethodGet {
		_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	info := requestInfo(conn, "http")
	if forwarded := strings.TrimSpace(strings.Split(request.Header.Get("X-Forwarded-For"), ",")[0]); forwarded != "" {
		if ip := net.ParseIP(forwarded); ip != nil {
			info.IP = ip.String()
			info.Family = ipFamily(ip)
			info.Hostname = reverseHostname(info.IP)
		}
	}
	logRequest(info)
	body := marshalResponse(info)
	_, _ = fmt.Fprintf(conn,
		"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: application/json; charset=utf-8\r\nX-Request-ID: %s\r\nConnection: close\r\n\r\n%s\n",
		len(body)+1, info.RequestID, body)
}

func handleSSH(conn net.Conn, hostKey ssh.Signer) {
	defer conn.Close()
	info := requestInfo(conn, "ssh")
	logRequest(info)
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(hostKey)
	serverConn, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		logEvent("SSH client %s (request: %s) disconnected: %v", info.IP, info.RequestID, err)
		return
	}
	defer serverConn.Close()
	go ssh.DiscardRequests(requests)

	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		pty := false
		for channelRequest := range channelRequests {
			switch channelRequest.Type {
			case "pty-req":
				pty = true
				_ = channelRequest.Reply(true, nil)
			case "shell":
				_ = channelRequest.Reply(true, nil)
				if err := writeSSHResponse(channel, info, pty); err != nil {
					logEvent("SSH response to %s (request: %s) failed: %v", info.IP, info.RequestID, err)
				}
				_ = channel.Close()
				return
			default:
				_ = channelRequest.Reply(false, nil)
			}
		}
	}
}

func writeSSHResponse(channel ssh.Channel, info response, pty bool) error {
	body := marshalResponse(info) + "\n"
	if pty {
		body = strings.ReplaceAll(body, "\n", "\r\n")
	}
	if _, err := io.WriteString(channel, body); err != nil {
		return fmt.Errorf("write response: %w", err)
	}
	if err := channel.CloseWrite(); err != nil {
		return fmt.Errorf("send EOF: %w", err)
	}
	if _, err := channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0})); err != nil {
		return fmt.Errorf("send exit status: %w", err)
	}
	return nil
}

func requestInfo(conn net.Conn, protocol string) response {
	ip := ""
	port := ""
	if address, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		parsedIP := address.IP
		if parsedIP != nil && parsedIP.To4() != nil {
			parsedIP = parsedIP.To4()
		}
		ip = parsedIP.String()
		port = fmt.Sprint(address.Port)
	}
	requestID := newRequestID()
	return response{
		Comment:   fmt.Sprintf("##     Your IP Address is %s (%s)     ##", ip, port),
		Family:    ipFamily(net.ParseIP(ip)),
		IP:        ip,
		Port:      port,
		Protocol:  protocol,
		Hostname:  reverseHostname(ip),
		RequestID: requestID,
		Version:   version,
		Website:   websiteURL,
	}
}

func ipFamily(ip net.IP) string {
	if ip == nil {
		return "undefined"
	}
	if ip.To4() != nil {
		return "ipv4"
	}
	if ip.To16() != nil {
		return "ipv6"
	}
	return "undefined"
}

func reverseHostname(ip string) string {
	if ip == "" {
		return ""
	}
	hostnames, err := net.LookupAddr(ip)
	if err != nil || len(hostnames) == 0 {
		return ip
	}
	return strings.TrimSuffix(hostnames[0], ".")
}

func newRequestID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(id[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

func marshalResponse(info response) string {
	body, _ := json.MarshalIndent(info, "", "")
	return string(body)
}

func writeJSON(writer io.Writer, info response) {
	_, _ = fmt.Fprintf(writer, "%s\n", marshalResponse(info))
}

func logRequest(info response) {
	metrics.record(info)
	logEvent("Connection from [ip: %s, port: %s, proto: %s, id: %s]", info.IP, info.Port, info.Protocol, info.RequestID)
}

func logEvent(format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	line := time.Now().Format("2006-01-02T15:04:05") + ": " + message
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Println(line)
	if err := os.MkdirAll("logs", 0755); err != nil {
		fmt.Printf("Unable to create log directory: %v\n", err)
		return
	}
	filename := filepath.Join("logs", "checkmyip_"+time.Now().Format("20060102")+".log")
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Printf("Unable to log to %s: %v\n", filename, err)
		return
	}
	_, _ = fmt.Fprintln(file, line)
	_ = file.Close()
}

func loadHostKey(path string) (ssh.Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		key, parseErr := ssh.ParsePrivateKey(data)
		if parseErr == nil {
			return key, nil
		}
		corruptPath := path + ".corrupt"
		if _, statErr := os.Stat(corruptPath); statErr == nil {
			corruptPath += "." + time.Now().Format("20060102150405")
		}
		if renameErr := os.Rename(path, corruptPath); renameErr != nil {
			return nil, fmt.Errorf("invalid SSH key (%v), rename failed: %w", parseErr, renameErr)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	keyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	data := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyBytes})
	if err := os.WriteFile(path, data, 0600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(privateKey)
}
