package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
)

// The vectors are hbb_common's test_wire_vectors (tcp.rs).
func TestWireVectors(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = 0x11
	}
	cs := &cipherState{sendKey: key}
	if got := hex.EncodeToString(cs.seal([]byte("hello"))); got != "3b768f827fdcc4af555b9e42533be6611e2c333481" {
		t.Fatalf("v0 frame %s", got)
	}
	ipk, rpk := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 32)
	for _, c := range []struct {
		adv        uint32
		send, recv string
	}{
		{1, "c189ec6e1935c0751cfc85a0f075405cae507d7925bb19687caf56cbb54e0ecf", "8a62648e9195cb10ea900c0a24d2a166c1e982347a2dc6833c3e756bf5715d36"},
		{3, "25b0778ae600f9731c7fa457d1cc5d40071b0aa3d34c90b53e1d5344b0e7123a", "5bbde0ac6a708d4cd1ff807125d79cb6030bde62f7a66b6cc1a79e31bd657756"},
	} {
		send := deriveSubkey(key[:], 1, c.adv, 1, ipk, rpk) // the initiator sends under direction 1
		recv := deriveSubkey(key[:], 2, c.adv, 1, ipk, rpk)
		if hex.EncodeToString(send[:]) != c.send || hex.EncodeToString(recv[:]) != c.recv {
			t.Fatalf("advertised %d: send %x recv %x", c.adv, send, recv)
		}
	}
}

func TestFramesAndMangle(t *testing.T) {
	for _, n := range []int{0, 1, 63, 64, 0x3FFF, 0x4000, 0x3FFFFF, 0x400000} {
		data := bytes.Repeat([]byte{7}, n)
		got, err := readFrame(bytes.NewReader(encodeFrame(data)), 1<<30)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("frame of %d: %v", n, err)
		}
	}
	a := &net.TCPAddr{IP: net.IPv4(172, 30, 0, 3), Port: 51234}
	if got := unmangle(mangle(a)); got != "172.30.0.3:51234" {
		t.Fatalf("mangle round trip %s", got)
	}
}
