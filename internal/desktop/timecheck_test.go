package desktop

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestTimeOffset(t *testing.T) {
	for _, bad := range []bool{true, false} {
		c, p := net.Pipe()
		go func() {
			defer p.Close()
			var packet [48]byte
			if _, err := io.ReadFull(p, packet[:]); err != nil {
				return
			}
			packet[0], packet[1] = 0x24, 2
			if !bad {
				copy(packet[24:], packet[40:])
			}
			v := binary.BigEndian.Uint64(packet[40:]) + 2<<32
			binary.BigEndian.PutUint64(packet[32:], v)
			binary.BigEndian.PutUint64(packet[40:], v)
			p.Write(packet[:])
		}()
		offset, err := ntpOffset(c)
		c.Close()
		if bad != (err != nil) || !bad && (offset < time.Second || offset > 3*time.Second) {
			t.Fatal(offset, err)
		}
	}
}
