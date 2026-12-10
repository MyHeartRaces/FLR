package socks

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestDialConsumesFragmentedReplyWithoutEatingPayload(t *testing.T) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		defer c.Close()
		b := make([]byte, 3)
		io.ReadFull(c, b)
		c.Write([]byte{5, 0})
		b = make([]byte, 10)
		io.ReadFull(c, b)
		for _, v := range []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1} {
			c.Write([]byte{v})
		}
		c.Write([]byte("payload"))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, e := DialContext(ctx, l.Addr().String(), "8.8.8.8:443")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	b := make([]byte, 7)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "payload" {
		t.Fatal("SOCKS parser corrupted TCP stream", e)
	}
}
func TestUDPFrameRejectsFragmentsAndTruncation(t *testing.T) {
	for _, b := range [][]byte{{0, 0, 1, 1, 1, 1, 1, 1, 0, 53}, {0, 0, 0, 1, 1}} {
		if _, _, e := DecodeUDP(b); e == nil {
			t.Fatal("malformed UDP relay frame accepted")
		}
	}
}

func TestUDPExchangeRTTExcludesAssociationSetup(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	relay.SetDeadline(deadline)

	const setupDelay = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(deadline)
		buf := make([]byte, 64)
		if _, err = io.ReadFull(conn, buf[:3]); err != nil {
			done <- err
			return
		}
		if _, err = conn.Write([]byte{5, 0}); err != nil {
			done <- err
			return
		}
		if _, err = io.ReadFull(conn, buf[:10]); err != nil {
			done <- err
			return
		}
		time.Sleep(setupDelay)
		addr, err := address(relay.LocalAddr().String())
		if err != nil {
			done <- err
			return
		}
		if _, err = conn.Write(append([]byte{5, 0, 0}, addr...)); err != nil {
			done <- err
			return
		}
		size, from, err := relay.ReadFrom(buf)
		if err == nil {
			_, err = relay.WriteTo(buf[:size], from)
		}
		done <- err
	}()

	start := time.Now()
	reply, rtt, err := UDPExchangeWithRTT(ctx, listener.Addr().String(), "203.0.113.8:53", []byte("question"))
	if err != nil || string(reply) != "question" {
		t.Fatalf("exchange failed: %q, %v", reply, err)
	}
	if total := time.Since(start); rtt <= 0 || total-rtt < setupDelay {
		t.Fatalf("association setup is included: RTT %v, total %v", rtt, total)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
