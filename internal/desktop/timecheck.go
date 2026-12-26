package desktop

import (
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/zatxm/proxysail-app/internal/profile"
)

// TimeOffset is an on-demand clock diagnostic. It never changes the system clock.
func TimeOffset(server string) (time.Duration, error) {
	if !profile.ValidHost(server) {
		return 0, errors.New("时间服务器地址无效")
	}
	c, err := net.DialTimeout("udp", net.JoinHostPort(server, "123"), 4*time.Second)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return ntpOffset(c)
}

func ntpOffset(c net.Conn) (time.Duration, error) {
	var packet [48]byte
	packet[0] = 0x23
	sent := time.Now()
	if err := c.SetDeadline(sent.Add(4 * time.Second)); err != nil {
		return 0, err
	}
	stamp := uint64(sent.Unix()+2208988800)<<32 | uint64(sent.Nanosecond())<<32/1e9
	binary.BigEndian.PutUint64(packet[40:], stamp)
	if _, err := c.Write(packet[:]); err != nil {
		return 0, err
	}
	n, err := c.Read(packet[:])
	received := time.Now()
	if err != nil {
		return 0, err
	}
	read := func(i int) uint64 { return binary.BigEndian.Uint64(packet[i:]) }
	if n != 48 || packet[0]>>6 == 3 || packet[0]&7 != 4 || packet[1] == 0 || packet[1] > 15 || read(24) != stamp || read(32) == 0 || read(40) == 0 {
		return 0, errors.New("时间服务器响应无效")
	}
	// Relative timestamps keep the calculation valid at the 2036 era boundary.
	diff := func(ts uint64) time.Duration {
		delta := int64(ts - stamp)
		return time.Duration(delta>>32)*time.Second + time.Duration(uint64(uint32(delta))*1e9>>32)
	}
	return (diff(read(32)) + diff(read(40)) - received.Sub(sent)) / 2, nil
}
