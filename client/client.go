package client

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"time"
)

const DefaultServer = "telnetmyip.com"

type Response struct {
	Comment   string `json:"comment"`
	Family    string `json:"family"`
	IP        string `json:"ip"`
	Port      string `json:"port"`
	Protocol  string `json:"protocol"`
	Hostname  string `json:"hostname"`
	RequestID string `json:"request"`
	Version   string `json:"version"`
	Forked    string `json:"forked-from"`
}

type Client struct {
	Server  string
	Port    int
	Family  string
	Timeout time.Duration
}

func NewClient() *Client {
	return &Client{
		Server:  DefaultServer,
		Port:    23,
		Family:  "auto",
		Timeout: 10 * time.Second,
	}
}

func (client *Client) SetFamily(family string) error {
	switch family {
	case "auto", "ipv4", "ipv6":
		client.Family = family
		return nil
	default:
		return fmt.Errorf("family must be auto, ipv4, or ipv6")
	}
}

func (client *Client) Get() (Response, error) {
	if client.Port < 1 || client.Port > 65535 {
		return Response{}, fmt.Errorf("invalid server port %d", client.Port)
	}
	families := []string{"tcp6", "tcp4"}
	switch client.Family {
	case "auto":
	case "ipv4":
		families = []string{"tcp4"}
	case "ipv6":
		families = []string{"tcp6"}
	default:
		return Response{}, fmt.Errorf("family must be auto, ipv4, or ipv6")
	}

	timeout := client.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	address := net.JoinHostPort(client.Server, strconv.Itoa(client.Port))
	var lastErr error
	for _, network := range families {
		conn, err := net.DialTimeout(network, address, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		var response Response
		err = json.NewDecoder(conn).Decode(&response)
		_ = conn.Close()
		if err != nil {
			return Response{}, fmt.Errorf("decode CheckMyIP response: %w", err)
		}
		return response, nil
	}
	return Response{}, fmt.Errorf("connect to CheckMyIP server: %w", lastErr)
}
