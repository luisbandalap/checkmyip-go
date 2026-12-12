package client

import (
	"fmt"
	"net"
	"testing"
)

func TestSetFamily(t *testing.T) {
	client := NewClient()
	for _, family := range []string{"auto", "ipv4", "ipv6"} {
		if err := client.SetFamily(family); err != nil {
			t.Errorf("SetFamily(%q): %v", family, err)
		}
	}
	if err := client.SetFamily("other"); err == nil {
		t.Error("SetFamily accepted an unsupported family")
	}
}

func TestGet(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprintln(conn, `{"ip":"203.0.113.10","family":"ipv4","protocol":"telnet","website":"https://github.com/luisbandalap/checkmyip"}`)
	}()

	address := listener.Addr().(*net.TCPAddr)
	client := NewClient()
	client.Server = "127.0.0.1"
	client.Port = address.Port
	if err := client.SetFamily("ipv4"); err != nil {
		t.Fatal(err)
	}
	response, err := client.Get()
	if err != nil {
		t.Fatal(err)
	}
	if response.IP != "203.0.113.10" || response.Family != "ipv4" || response.Protocol != "telnet" || response.Website != "https://github.com/luisbandalap/checkmyip" {
		t.Errorf("Get() = %#v", response)
	}
}
