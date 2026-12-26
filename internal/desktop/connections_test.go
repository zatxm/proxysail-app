package desktop

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestActiveConnectionControl(t *testing.T) {
	a := autoSelectApp(t)
	a.config.Settings.Mode = "direct"
	peer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err = a.Connect(); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Connections("../"); err == nil {
		t.Fatal("accepted malformed id")
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", a.config.Settings.Port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", peer.Addr(), peer.Addr())
	r := bufio.NewReader(c)
	if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, " 200 ") {
		t.Fatal(line, err)
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	list, err := a.Connections("")
	if err != nil || len(list) != 1 || list[0].Metadata.DestinationIP != "127.0.0.1" {
		t.Fatal(list, err)
	}
	if _, err = a.Connections(list[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err = r.ReadByte(); err == nil {
		t.Fatal("still connected")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal(err)
	}
}
