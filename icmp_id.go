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
	"errors"
	"fmt"
	"math"
	"net"
	"runtime"
	"sync"
	"time"

	"golang.org/x/net/icmp"
)

const idReuseDelay = time.Minute

var _pingIDs = idPool{leases: make(map[int]time.Time)}

type idPool struct {
	mu sync.Mutex
	// A zero deadline marks an active lease.
	leases    map[int]time.Time
	nextSweep time.Time
}

func (pool *idPool) acquire(preferred int, exact bool) (int, error) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	now := time.Now()
	if !now.Before(pool.nextSweep) {
		for id, until := range pool.leases {
			if !until.IsZero() && !now.Before(until) {
				delete(pool.leases, id)
			}
		}
		pool.nextSweep = now.Add(idReuseDelay)
	}
	id := preferred
	for range 1 << 16 {
		until, exists := pool.leases[id]
		if !exists || (!until.IsZero() && !now.Before(until)) {
			pool.leases[id] = time.Time{}
			return id, nil
		}
		if exact {
			return 0, fmt.Errorf("ICMP ID %d is in use or awaiting reuse", id)
		}
		id = (id + 1) & math.MaxUint16
	}
	return 0, errors.New("no available ICMP ID")
}

func (pool *idPool) release(id int) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.leases[id] = time.Now().Add(idReuseDelay)
}

type idProbe struct {
	sentAt   time.Time
	received bool
}

func (p *Pinger) reserveID() error {
	if runtime.GOOS != "linux" || !p.Privileged() {
		return errors.New("ICMP ID tracking requires privileged ICMP on Linux")
	}
	if p.Count < 1 || p.Count > 1<<16 {
		return fmt.Errorf("ICMP ID tracking requires Count between 1 and 65536, got %d", p.Count)
	}
	if p.Size < 0 || p.Size > math.MaxUint16-8 {
		return fmt.Errorf("invalid ICMP payload size %d", p.Size)
	}
	ip := p.ipaddr.IP
	if !ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
		return fmt.Errorf("ICMP ID tracking requires a unicast target, got %v", ip)
	}
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.id < 0 || p.id > math.MaxUint16 {
		return fmt.Errorf("ICMP ID %d is outside [0, 65535]", p.id)
	}
	id, err := _pingIDs.acquire(p.id, p.explicitID)
	if err != nil {
		return err
	}
	p.id = id
	return nil
}

func (p *Pinger) processIDReply(msg *icmp.Message, recv *packet) {
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok || msg.Code != 0 || echo.ID != p.id || echo.Seq >= len(p.idProbes) {
		return
	}
	src, ok := recv.addr.(*net.IPAddr)
	if !ok || !src.IP.Equal(p.ipaddr.IP) || (p.ipaddr.Zone != "" && src.Zone != p.ipaddr.Zone) {
		return
	}
	// A UUID-tracked pinger can independently choose the same header ID.
	for _, b := range echo.Data {
		if b != 0 {
			return
		}
	}
	probe := &p.idProbes[echo.Seq]
	if recv.receivedAt.Before(probe.sentAt) {
		return
	}
	pkt := &Packet{
		Rtt:    recv.receivedAt.Sub(probe.sentAt),
		IPAddr: src,
		Addr:   src.String(),
		Nbytes: recv.nbytes,
		TTL:    recv.ttl,
		ID:     echo.ID,
		Seq:    echo.Seq,
	}
	if probe.received {
		p.statsMu.Lock()
		p.PacketsRecvDuplicates++
		p.statsMu.Unlock()
		if p.OnDuplicateRecv != nil {
			p.OnDuplicateRecv(pkt)
		}
		return
	}
	probe.received = true
	p.updateStatistics(pkt)
	if p.OnRecv != nil {
		p.OnRecv(pkt)
	}
}
