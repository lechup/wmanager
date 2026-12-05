// relay-trial: the smallest ID (rendezvous) server and relay that carry a session between two
// unmodified RustDesk clients, every connection through the relay. A feasibility trial only.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

type server struct {
	priv      ed25519.PrivateKey
	pubB64    string // the clients' `key` option
	relayHost string // what RequestRelay and RelayResponse name as the relay
	kx        int    // key exchange version advertised on rendezvous TCP, -1 for none
	checkKey  bool   // refuse a licence_key other than ours (punch requests and the relay)

	udp *net.UDPConn

	mu      sync.Mutex
	peers   map[string]*peer
	pending map[string]chan *relayAck // by the mangled controller address in RequestRelay

	relayMu sync.Mutex
	waiting map[string]*relaySide // by uuid
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("bad key file %s", path)
		}
		return ed25519.PrivateKey(raw), nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := os.WriteFile(path+".pub", []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return nil, err
	}
	log.Printf("generated a new key in %s", path)
	return priv, nil
}

// sign is libsodium's combined crypto_sign: the 64-byte signature followed by the message.
func (s *server) sign(msg []byte) []byte {
	return append(ed25519.Sign(s.priv, msg), msg...)
}

func main() {
	keyFile := flag.String("key-file", "id_ed25519", "the server's ed25519 key (base64 of the 64-byte private key); created when absent")
	relayHost := flag.String("relay-host", "relay-trial-srv", "the relay's address as clients reach it (port 21117 implied)")
	kx := flag.Int("kx", 1, "key exchange version advertised on rendezvous TCP (0 or 1); -1 sends none")
	checkKey := flag.Bool("check-key", true, "refuse a licence_key that is not this server's public key")
	flag.Parse()
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	priv, err := loadKey(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{
		priv:      priv,
		pubB64:    base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
		relayHost: *relayHost,
		kx:        *kx,
		checkKey:  *checkKey,
		peers:     map[string]*peer{},
		pending:   map[string]chan *relayAck{},
		waiting:   map[string]*relaySide{},
	}
	log.Printf("public key (the clients' key option): %s; relay %s; kx %d; check-key %v", s.pubB64, s.relayHost, s.kx, s.checkKey)

	ua, _ := net.ResolveUDPAddr("udp", ":21116")
	if s.udp, err = net.ListenUDP("udp", ua); err != nil {
		log.Fatal(err)
	}
	go s.serveUDP()
	listen := func(port int, handle func(net.Conn)) {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					log.Printf("accept %d: %v", port, err)
					continue
				}
				go handle(c)
			}
		}()
	}
	listen(21116, func(c net.Conn) { s.serveTCP(c, 21116) })
	listen(21115, func(c net.Conn) { s.serveTCP(c, 21115) })
	listen(21117, s.serveRelay)
	// 21114 is the API server a custom rendezvous server implies; log what the client asks there.
	go func() {
		log.Fatal(http.ListenAndServe(":21114", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, _ := io.Copy(io.Discard, r.Body)
			log.Printf("rx http      %-21s %s %s (%d bytes body) -> 404", r.RemoteAddr, r.Method, r.URL.Path, n)
			http.NotFound(w, r)
		})))
	}()
	select {}
}
