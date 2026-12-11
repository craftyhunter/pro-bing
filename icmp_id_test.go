// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package probing

import (
	"bytes"
	"context"
	"math"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type echoCapture struct {
	testPacketConn
	requestType icmp.Type
	data        []byte
}

func (c *echoCapture) ICMPRequestType() icmp.Type { return c.requestType }

func (c *echoCapture) WriteTo(data []byte, _ net.Addr) (int, error) {
	c.data = bytes.Clone(data)
	return len(data), nil
}

func TestICMPIDSeries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, addr     string
		request, reply icmp.Type
		size           int
	}{
		{"ipv4 empty", "127.0.0.1", ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply, 0},
		{"ipv6 empty", "::1", ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply, 0},
		{"short payload", "::1", ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := New(tc.addr)
				p.SetIPAddr(&net.IPAddr{IP: net.ParseIP(tc.addr)})
				p.SetPrivileged(true)
				p.UseICMPID, p.Size, p.Count = true, tc.size, 4
				var received, duplicates []int
				p.OnRecv = func(pkt *Packet) { received = append(received, pkt.Seq) }
				p.OnDuplicateRecv = func(pkt *Packet) { duplicates = append(duplicates, pkt.Seq) }

				conn := &echoCapture{requestType: tc.request}
				for seq := range p.Count {
					if err := p.sendICMP(conn); err != nil {
						t.Fatal(err)
					}
					msg, err := icmp.ParseMessage(tc.request.Protocol(), conn.data)
					if err != nil {
						t.Fatal(err)
					}
					echo := msg.Body.(*icmp.Echo)
					if msg.Type != tc.request || len(conn.data) != 8+tc.size || echo.Seq != seq || echo.ID != p.ID() {
						t.Fatalf("unexpected request %d: %x", seq, conn.data)
					}
				}
				deliver := func(seq, id, code, size int, src *net.IPAddr, at time.Time) {
					t.Helper()
					msg := icmp.Message{Type: tc.reply, Code: code, Body: &icmp.Echo{ID: id, Seq: seq, Data: make([]byte, size)}}
					data, err := msg.Marshal(nil)
					if err != nil {
						t.Fatal(err)
					}
					pkt := packet{bytes: append(data, 0, 0), nbytes: len(data), ttl: 64, addr: src, receivedAt: at}
					if err := p.processPacket(&pkt); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				deliver(0, p.ID(), 0, tc.size+1, p.ipaddr, start)
				deliver(0, p.ID()^1, 0, tc.size, p.ipaddr, start)
				deliver(0, p.ID(), 1, tc.size, p.ipaddr, start)
				deliver(42, p.ID(), 0, tc.size, p.ipaddr, start)
				deliver(0, p.ID(), 0, tc.size, &net.IPAddr{IP: net.IPv4(127, 0, 0, 2)}, start)
				deliver(0, p.ID(), 0, tc.size, p.ipaddr, start.Add(-time.Millisecond))
				deliver(2, p.ID(), 0, tc.size, p.ipaddr, start.Add(time.Millisecond))
				deliver(0, p.ID(), 0, tc.size, p.ipaddr, start.Add(3*time.Millisecond))
				deliver(2, p.ID(), 0, tc.size, p.ipaddr, start.Add(8*time.Millisecond))
				stats := p.Statistics()
				if stats.PacketsSent != 4 || stats.PacketsRecv != 2 || stats.PacketsRecvDuplicates != 1 || stats.PacketLoss != 50 ||
					stats.MinRtt != time.Millisecond || stats.AvgRtt != 2*time.Millisecond || stats.MaxRtt != 3*time.Millisecond {
					t.Fatalf("unexpected statistics: %+v", stats)
				}
				if !slices.Equal(received, []int{2, 0}) || !slices.Equal(duplicates, []int{2}) {
					t.Fatalf("received %v, duplicates %v", received, duplicates)
				}
			})
		})
	}
}

func TestICMPIDPool(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pool := idPool{leases: make(map[int]time.Time)}
		const count = 20
		ids := make(chan int, count)
		for range count {
			go func() {
				id, err := pool.acquire(math.MaxUint16, false)
				if err != nil {
					t.Error(err)
				}
				ids <- id
			}()
		}
		seen := map[int]bool{}
		for range count {
			id := <-ids
			if seen[id] {
				t.Fatalf("duplicate lease %d", id)
			}
			seen[id] = true
		}
		if _, err := pool.acquire(math.MaxUint16, true); err == nil {
			t.Fatal("reserved ID acquired twice")
		}
		pool.release(math.MaxUint16)
		if _, err := pool.acquire(math.MaxUint16, true); err == nil {
			t.Fatal("released ID available too soon")
		}
		time.Sleep(idReuseDelay)
		if id, err := pool.acquire(math.MaxUint16, true); err != nil || id != math.MaxUint16 {
			t.Fatalf("reacquire: %d, %v", id, err)
		}
	})
}

func TestICMPIDValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		enable, raw bool
		addr        string
		count, size int
		want        string
	}{
		{"default mode", false, true, "127.0.0.1", 1, 0, "minimum required size"},
		{"unprivileged", true, false, "127.0.0.1", 1, 0, "privileged"},
		{"infinite", true, true, "127.0.0.1", -1, 0, "Count"},
		{"zero count", true, true, "127.0.0.1", 0, 0, "Count"},
		{"would wrap", true, true, "127.0.0.1", 65537, 0, "Count"},
		{"negative size", true, true, "127.0.0.1", 1, -1, "size"},
		{"multicast", true, true, "ff02::1", 1, 0, "unicast"},
		{"broadcast", true, true, "255.255.255.255", 1, 0, "unicast"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := New(tc.addr)
			p.SetIPAddr(&net.IPAddr{IP: net.ParseIP(tc.addr)})
			p.SetPrivileged(tc.raw)
			p.UseICMPID, p.Size, p.Count = tc.enable, tc.size, tc.count
			want := tc.want
			if tc.enable && runtime.GOOS != "linux" {
				want = "Linux"
			}
			if err := p.RunWithContext(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Run error = %v, want %q", err, want)
			}
		})
	}
}

func TestICMPIDExplicitReservation(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("raw ICMP ID tracking requires Linux")
	}
	p := New("::1")
	p.SetIPAddr(&net.IPAddr{IP: net.IPv6loopback})
	p.SetPrivileged(true)
	p.UseICMPID, p.Size, p.Count = true, 0, 1<<16
	if err := p.reserveID(); err != nil {
		t.Fatal(err)
	}
	defer _pingIDs.release(p.ID())

	other := New("::1")
	other.SetIPAddr(p.ipaddr)
	other.SetPrivileged(true)
	other.UseICMPID, other.Size, other.Count = true, 0, 1
	other.SetID(p.ID())
	if err := other.Run(); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("Run with a reserved explicit ID returned %v", err)
	}
}
