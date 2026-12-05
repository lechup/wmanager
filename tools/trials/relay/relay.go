package main

import (
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"relaytrial/pb"
)

type relaySide struct {
	c    net.Conn
	role string // "controller" names the peer id in its RequestRelay, the controlled side does not
	addr string
}

// serveRelay reads the one RequestRelay a relay connection starts with, pairs the two sides by
// uuid, then copies bytes both ways without looking at them (they are end-to-end encrypted).
func (s *server) serveRelay(c net.Conn) {
	addr := c.RemoteAddr().String()
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	b, err := readFrame(c, maxRzFrame)
	if err != nil {
		log.Printf("-- relay %s: no request (%v)", addr, err)
		c.Close()
		return
	}
	m := &pb.RendezvousMessage{}
	if err := proto.Unmarshal(b, m); err != nil || m.GetRequestRelay() == nil {
		log.Printf("-- relay %s: first frame is not a RequestRelay", addr)
		c.Close()
		return
	}
	logMsg("rx", "relay", addr, m)
	rr := m.GetRequestRelay()
	if s.checkKey && rr.LicenceKey != s.pubB64 {
		log.Printf("-- relay %s: wrong licence_key, refused", addr)
		c.Close()
		return
	}
	if rr.Uuid == "" {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	side := &relaySide{c: c, role: "controlled", addr: addr}
	if rr.Id != "" {
		side.role = "controller"
	}
	s.relayMu.Lock()
	other := s.waiting[rr.Uuid]
	if other != nil {
		delete(s.waiting, rr.Uuid)
		s.relayMu.Unlock()
		go pipe(rr.Uuid, other, side)
		return
	}
	s.waiting[rr.Uuid] = side
	s.relayMu.Unlock()
	log.Printf("-- relay %s (%s) waits for its pair, uuid %s", addr, side.role, rr.Uuid)
	time.AfterFunc(30*time.Second, func() {
		s.relayMu.Lock()
		defer s.relayMu.Unlock()
		if s.waiting[rr.Uuid] == side {
			delete(s.waiting, rr.Uuid)
			log.Printf("-- relay %s: no pair within 30 s, closed", addr)
			c.Close()
		}
	})
}

type countingWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (cw countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n.Add(int64(n))
	return n, err
}

func pipe(uuid string, a, b *relaySide) {
	start := time.Now()
	log.Printf("-- relay paired %s (%s) <-> %s (%s), uuid %s", a.addr, a.role, b.addr, b.role, uuid)
	var ab, ba atomic.Int64
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				log.Printf("-- relay %s: %s->%s %d B, %s->%s %d B", uuid[:8], a.role, b.role, ab.Load(), b.role, a.role, ba.Load())
			}
		}
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src *relaySide, n *atomic.Int64) {
		defer wg.Done()
		io.Copy(countingWriter{dst.c, n}, src.c)
		// one side ended: end both
		a.c.Close()
		b.c.Close()
	}
	go cp(b, a, &ab)
	go cp(a, b, &ba)
	wg.Wait()
	close(done)
	log.Printf("-- relay %s closed after %s: %s->%s %d B, %s->%s %d B, total %.2f MB",
		uuid[:8], time.Since(start).Round(time.Millisecond), a.role, b.role, ab.Load(), b.role, a.role, ba.Load(),
		float64(ab.Load()+ba.Load())/1e6)
}
