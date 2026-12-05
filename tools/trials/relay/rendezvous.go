package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"

	"relaytrial/pb"
)

const (
	regTimeout   = 30 * time.Second // a UDP registration counts as online this long
	keepAliveSec = 30               // told to TCP-registered peers; they drop at 1.5x without traffic
	heartbeat    = 15 * time.Second
	maxRzFrame   = 64 * 1024
)

type peer struct {
	id      string
	uuid    []byte
	pk      []byte // the peer's ed25519 public key, from RegisterPk
	ip      string
	udp     *net.UDPAddr // where a UDP-registered peer is reached
	tcp     *rzConn      // a TCP-registered peer's connection
	lastReg time.Time
}

func (p *peer) online() bool {
	if p.tcp != nil && !p.tcp.isClosed() {
		return true
	}
	return p.udp != nil && time.Since(p.lastReg) < regTimeout
}

type relayAck struct{ version string }

// rzConn is one rendezvous TCP connection; writes are serialised because the heartbeat and a
// relay request for a TCP-registered peer come from other goroutines.
type rzConn struct {
	c      net.Conn
	via    string
	addr   string
	mu     sync.Mutex
	cs     *cipherState
	closed bool
	busy   bool // a punch request is being answered
}

func (rc *rzConn) send(m *pb.RendezvousMessage) error {
	b, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	via := rc.via
	if rc.cs != nil {
		b = rc.cs.seal(b)
		via += "+enc"
	}
	logMsg("tx", via, rc.addr, m)
	_, err = rc.c.Write(encodeFrame(b))
	return err
}

func (rc *rzConn) isClosed() bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.closed
}

type kxState struct {
	pk         []byte // our ephemeral X25519 key as sent (high bit set from version 1)
	sk         *[32]byte
	advertised uint32
}

// offerKeyExchange opens the secure handshake: our ephemeral key signed by the server key, and
// from version 1 the signed KxParams beside it.
func (s *server) offerKeyExchange(rc *rzConn) *kxState {
	pub, sk, err := box.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pk := append([]byte{}, pub[:]...)
	ex := &pb.KeyExchange{Version: uint32(s.kx)}
	if s.kx >= 1 {
		pk[31] |= 0x80 // marks a server that signs its parameters; X25519 ignores the bit
		params, _ := proto.Marshal(&pb.KxParams{Pk: pk, Version: uint32(s.kx)})
		ex.SignedParams = s.sign(append([]byte("rdkx-params"), params...))
	}
	ex.Keys = [][]byte{s.sign(pk)}
	rc.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_KeyExchange{KeyExchange: ex}})
	return &kxState{pk: pk, sk: sk, advertised: uint32(s.kx)}
}

// completeKeyExchange takes the client's reply: its ephemeral key and the symmetric key sealed
// to ours, and the version it picked.
func (s *server) completeKeyExchange(rc *rzConn, kx *kxState, ex *pb.KeyExchange) error {
	if len(ex.Keys) != 2 || len(ex.Keys[0]) != 32 {
		return fmt.Errorf("bad key exchange reply")
	}
	var cpk [32]byte
	copy(cpk[:], ex.Keys[0])
	key, ok := box.Open(nil, ex.Keys[1], new([24]byte), &cpk, kx.sk)
	if !ok || len(key) != 32 {
		return fmt.Errorf("cannot open the sealed key")
	}
	cs := &cipherState{}
	switch ex.Version {
	case 0:
		copy(cs.sendKey[:], key)
		copy(cs.recvKey[:], key)
	case 1:
		if kx.advertised < 1 {
			return fmt.Errorf("version 1 picked, %d advertised", kx.advertised)
		}
		// The client sealed the key, so it is the initiator: we send under the responder's key.
		cs.recvKey = deriveSubkey(key, 1, kx.advertised, 1, ex.Keys[0], kx.pk)
		cs.sendKey = deriveSubkey(key, 2, kx.advertised, 1, ex.Keys[0], kx.pk)
	default:
		return fmt.Errorf("unknown version %d", ex.Version)
	}
	rc.mu.Lock()
	rc.cs = cs
	rc.mu.Unlock()
	log.Printf("-- %s %s secured, key exchange version %d", rc.via, rc.addr, ex.Version)
	return nil
}

func (s *server) serveTCP(c net.Conn, port int) {
	rc := &rzConn{c: c, via: fmt.Sprintf("tcp%d", port), addr: c.RemoteAddr().String()}
	defer func() {
		rc.mu.Lock()
		rc.closed = true
		rc.mu.Unlock()
		c.Close()
	}()
	log.Printf("-- %s %s connected", rc.via, rc.addr)
	var kx *kxState
	if port == 21116 && s.kx >= 0 {
		kx = s.offerKeyExchange(rc)
	}
	first, registered, beats := true, false, 0
	for {
		idle := 60 * time.Second
		if registered {
			idle = 3 * keepAliveSec * time.Second
		}
		c.SetReadDeadline(time.Now().Add(idle))
		b, err := readFrame(c, maxRzFrame)
		if err != nil {
			log.Printf("-- %s %s closed (%v), %d heartbeats echoed", rc.via, rc.addr, err, beats)
			return
		}
		if len(b) == 0 {
			beats++
			continue
		}
		via := rc.via
		if rc.cs != nil {
			if b, err = rc.cs.open(b); err != nil {
				log.Printf("-- %s %s %v", rc.via, rc.addr, err)
				return
			}
			via += "+enc"
		}
		m := &pb.RendezvousMessage{}
		if err := proto.Unmarshal(b, m); err != nil {
			log.Printf("rx %-9s %-21s not a RendezvousMessage (%d bytes)", via, rc.addr, len(b))
			continue
		}
		logMsg("rx", via, rc.addr, m)
		wasFirst := first
		first = false
		switch u := m.Union.(type) {
		case *pb.RendezvousMessage_KeyExchange:
			if !wasFirst || kx == nil {
				log.Printf("-- key exchange out of place, ignored")
				continue
			}
			if err := s.completeKeyExchange(rc, kx, u.KeyExchange); err != nil {
				log.Printf("-- %s %s key exchange failed: %v", rc.via, rc.addr, err)
				return
			}
		case *pb.RendezvousMessage_RegisterPk:
			res := s.registerPk(u.RegisterPk, c.RemoteAddr(), nil, rc)
			rc.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPkResponse{
				RegisterPkResponse: &pb.RegisterPkResponse{Result: res, KeepAlive: keepAliveSec}}})
			if res == pb.RegisterPkResponse_OK && !registered {
				registered = true
				go s.heartbeats(rc)
			}
		case *pb.RendezvousMessage_PunchHoleRequest:
			s.startPunch(rc, u.PunchHoleRequest)
		case *pb.RendezvousMessage_RequestRelay:
			// The controller's request_relay path: it picked the uuid itself.
			rr := u.RequestRelay
			go s.relayFor(rc, rr.Id, rr.Uuid, rr.Secure, rr.ConnType, true)
		case *pb.RendezvousMessage_RelayResponse:
			s.ack(u.RelayResponse)
		case *pb.RendezvousMessage_TestNatRequest:
			port := c.RemoteAddr().(*net.TCPAddr).Port
			rc.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_TestNatResponse{
				TestNatResponse: &pb.TestNatResponse{Port: int32(port)}}})
		case *pb.RendezvousMessage_OnlineRequest:
			rc.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_OnlineResponse{
				OnlineResponse: &pb.OnlineResponse{States: s.onlineStates(u.OnlineRequest.Peers)}}})
		}
	}
}

func (s *server) heartbeats(rc *rzConn) {
	for {
		time.Sleep(heartbeat)
		rc.mu.Lock()
		if rc.closed {
			rc.mu.Unlock()
			return
		}
		rc.c.Write([]byte{0}) // an empty frame, never encrypted; the client echoes it
		rc.mu.Unlock()
	}
}

func (s *server) serveUDP() {
	buf := make([]byte, 65536)
	for {
		n, addr, err := s.udp.ReadFromUDP(buf)
		if err != nil {
			log.Printf("udp: %v", err)
			continue
		}
		m := &pb.RendezvousMessage{}
		if err := proto.Unmarshal(buf[:n], m); err != nil {
			log.Printf("rx udp       %-21s not a RendezvousMessage (%d bytes)", addr, n)
			continue
		}
		logMsg("rx", "udp", addr.String(), m)
		switch u := m.Union.(type) {
		case *pb.RendezvousMessage_RegisterPeer:
			s.mu.Lock()
			p := s.peers[u.RegisterPeer.Id]
			requestPk := p == nil || len(p.pk) == 0 || p.ip != addr.IP.String()
			if p != nil && !requestPk {
				p.udp, p.lastReg = addr, time.Now()
			}
			s.mu.Unlock()
			s.sendUDP(addr, &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPeerResponse{
				RegisterPeerResponse: &pb.RegisterPeerResponse{RequestPk: requestPk}}})
		case *pb.RendezvousMessage_RegisterPk:
			res := s.registerPk(u.RegisterPk, addr, addr, nil)
			s.sendUDP(addr, &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPkResponse{
				RegisterPkResponse: &pb.RegisterPkResponse{Result: res}}})
		}
	}
}

func (s *server) sendUDP(addr *net.UDPAddr, m *pb.RendezvousMessage) {
	b, _ := proto.Marshal(m)
	logMsg("tx", "udp", addr.String(), m)
	s.udp.WriteToUDP(b, addr)
}

// registerPk binds an id to a uuid and a public key, first come first served as hbbs does.
// This is where a signed registration from wmanager's agent would be checked.
func (s *server) registerPk(rk *pb.RegisterPk, from net.Addr, udp *net.UDPAddr, tcp *rzConn) pb.RegisterPkResponse_Result {
	if len(rk.Id) < 6 || len(rk.Uuid) == 0 || len(rk.Pk) != 32 {
		return pb.RegisterPkResponse_UUID_MISMATCH
	}
	host, _, _ := net.SplitHostPort(from.String())
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[rk.Id]
	if p != nil && !bytes.Equal(p.uuid, rk.Uuid) {
		log.Printf("-- id %s is held by another uuid", rk.Id)
		return pb.RegisterPkResponse_UUID_MISMATCH
	}
	if p == nil {
		p = &peer{id: rk.Id}
		s.peers[rk.Id] = p
		log.Printf("-- new peer %s registered from %s", rk.Id, host)
	}
	p.uuid, p.pk, p.ip, p.lastReg = rk.Uuid, rk.Pk, host, time.Now()
	if udp != nil {
		p.udp = udp
	}
	if tcp != nil {
		p.tcp = tcp
	}
	return pb.RegisterPkResponse_OK
}

func (s *server) onlineStates(ids []string) []byte {
	states := make([]byte, (len(ids)+7)/8)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, id := range ids {
		if p := s.peers[id]; p != nil && p.online() {
			states[i/8] |= 1 << (7 - i%8)
		}
	}
	return states
}

// signedIdPk is what the controller verifies with the server key before it trusts the peer's
// own key: IdPk{id, pk} signed in sodium's combined form.
func (s *server) signedIdPk(p *peer) []byte {
	b, _ := proto.Marshal(&pb.IdPk{Id: p.id, Pk: p.pk})
	return s.sign(b)
}

func punchFailure(f pb.PunchHoleResponse_Failure) *pb.RendezvousMessage {
	return &pb.RendezvousMessage{Union: &pb.RendezvousMessage_PunchHoleResponse{
		PunchHoleResponse: &pb.PunchHoleResponse{Failure: f}}}
}

// startPunch answers a controller's PunchHoleRequest. It never hands out an address to punch
// to: the answer is always the relay.
func (s *server) startPunch(rc *rzConn, req *pb.PunchHoleRequest) {
	if s.checkKey && req.LicenceKey != s.pubB64 {
		rc.send(punchFailure(pb.PunchHoleResponse_LICENSE_MISMATCH))
		return
	}
	rc.mu.Lock()
	busy := rc.busy
	rc.busy = true
	rc.mu.Unlock()
	if busy {
		log.Printf("-- %s repeated its punch request while the first is answered; ignored", rc.addr)
		return
	}
	go s.relayFor(rc, req.Id, newUUID(), true, req.ConnType, false)
}

// relayFor sends RequestRelay to the controlled peer, waits for its RelayResponse, then gives
// the controller a RelayResponse with the same uuid and the peer's signed key.
func (s *server) relayFor(rc *rzConn, id, uuid string, secure bool, ct pb.ConnType, viaRequestRelay bool) {
	refuse := func(f pb.PunchHoleResponse_Failure, reason string) {
		if viaRequestRelay {
			rc.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{
				RelayResponse: &pb.RelayResponse{RefuseReason: reason}}})
		} else {
			rc.send(punchFailure(f))
		}
	}
	s.mu.Lock()
	p := s.peers[id]
	online := p != nil && p.online()
	var udp *net.UDPAddr
	var tcp *rzConn
	if p != nil {
		udp, tcp = p.udp, p.tcp
	}
	s.mu.Unlock()
	if p == nil {
		refuse(pb.PunchHoleResponse_ID_NOT_EXIST, "ID does not exist")
		return
	}
	if !online {
		refuse(pb.PunchHoleResponse_OFFLINE, "Remote desktop is offline")
		return
	}
	sa := mangle(rc.c.RemoteAddr())
	ch := make(chan *relayAck, 1)
	s.mu.Lock()
	s.pending[string(sa)] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, string(sa))
		s.mu.Unlock()
	}()
	req := &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{
		Id: id, Uuid: uuid, SocketAddr: sa, RelayServer: s.relayHost, Secure: secure, ConnType: ct}}}
	if tcp != nil && !tcp.isClosed() {
		tcp.send(req)
	} else {
		s.sendUDP(udp, req)
	}
	var ack *relayAck
	select {
	case ack = <-ch:
	case <-time.After(10 * time.Second):
		log.Printf("-- peer %s did not answer the relay request", id)
		refuse(pb.PunchHoleResponse_OFFLINE, "Remote desktop is offline")
		return
	}
	rc.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{RelayResponse: &pb.RelayResponse{
		Uuid: uuid, RelayServer: s.relayHost, Version: ack.version,
		Union: &pb.RelayResponse_Pk{Pk: s.signedIdPk(p)}}}})
}

// ack is the controlled peer's RelayResponse: it echoes the socket_addr of the request.
func (s *server) ack(rr *pb.RelayResponse) {
	s.mu.Lock()
	ch := s.pending[string(rr.SocketAddr)]
	s.mu.Unlock()
	if ch == nil {
		log.Printf("-- relay response matches no pending request")
		return
	}
	select {
	case ch <- &relayAck{version: rr.Version}:
	default: // a repeated response
	}
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
