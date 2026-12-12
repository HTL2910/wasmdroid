// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe

package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func dialPath(t *testing.T, srv *httptest.Server, path string) *client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+path, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {page}}})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadLimit(maxMessage)
	t.Cleanup(func() { c.CloseNow() })
	cl := &client{t: t, c: c, ctx: ctx}
	if p := cl.next(); p.typ != pktContinue || p.id != 0 || binary.LittleEndian.Uint32(p.payload) != queueSize {
		t.Fatalf("first packet %+v, want CONTINUE 0 %d", p, queueSize)
	}
	return cl
}

func TestParseWispRoute(t *testing.T) {
	cases := []struct {
		path   string
		devID  string
		isDev  bool
		wantOK bool
	}{
		{"/", "", false, true},
		{"/wisp/", "", false, true},
		{"/wisp/phone-1/", "phone-1", true, true},
		{"/wisp/dev_a1/", "dev_a1", true, true},
		{"/wisp/phone-1", "", true, false},
		{"/wisp/../", "", true, false},
		{"/wisp/a/b/", "", true, false},
		{"/wisp/BAD!/", "", true, false},
		{"/other/", "", false, false},
	}
	for _, tc := range cases {
		id, isDev, ok := parseWispRoute(tc.path)
		if id != tc.devID || isDev != tc.isDev || ok != tc.wantOK {
			t.Errorf("parseWispRoute(%q) = (%q, %v, %v), want (%q, %v, %v)",
				tc.path, id, isDev, ok, tc.devID, tc.isDev, tc.wantOK)
		}
	}
}

func TestLoadDevicesFileAndHotReload(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "devices.json")
	if err := os.WriteFile(p, []byte(`[{"id":"phone1","proxy":"socks5://127.0.0.1:1080","strictProxy":true}]`), 0600); err != nil {
		t.Fatal(err)
	}
	ds, err := LoadDevicesFile(p)
	if err != nil {
		t.Fatal(err)
	}
	dev, ok := ds.Lookup("phone1")
	if !ok || dev.Proxy != "socks5://127.0.0.1:1080" || !dev.Strict() {
		t.Fatalf("got (%+v, %v)", dev, ok)
	}
	// Update file with new mtime and {"devices": [...]} object format.
	nextTime := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(p, []byte(`{"devices":[{"id":"phone1","proxy":"http://127.0.0.1:8080","killSwitch":true}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, nextTime, nextTime); err != nil {
		t.Fatal(err)
	}
	dev, ok = ds.Lookup("phone1")
	if !ok || dev.Proxy != "http://127.0.0.1:8080" || !dev.Strict() {
		t.Fatalf("after reload: got (%+v, %v)", dev, ok)
	}
}

// startMockSOCKS5 runs a SOCKS5 TCP (CONNECT, ATYP=0x03) + UDP ASSOCIATE proxy forwarding to targetAddr.
func startMockSOCKS5(t *testing.T, wantUser, wantPass, targetTCPAddr string) (proxyAddr string, seenATYP *atomic.Uint32, seenHost chan string) {
	t.Helper()
	seenATYP = &atomic.Uint32{}
	seenHost = make(chan string, 8)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	// Shared UDP relay socket for UDP ASSOCIATE.
	udpRelay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udpRelay.Close() })
	udpRelayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udpRelay.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 7 || buf[3] != 0x03 {
				continue
			}
			hlen := int(buf[4])
			if n < 7+hlen {
				continue
			}
			host := string(buf[5 : 5+hlen])
			port := int(binary.BigEndian.Uint16(buf[5+hlen : 7+hlen]))
			payload := buf[7+hlen : n]
			seenATYP.Store(0x03)
			select {
			case seenHost <- host:
			default:
			}
			// Forward to real local UDP echo server if target port matches or echo directly with prefix.
			targetConn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				continue
			}
			_, _ = targetConn.Write(payload)
			var rbuf [4096]byte
			_ = targetConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			rn, err := targetConn.Read(rbuf[:])
			targetConn.Close()
			if err != nil {
				continue
			}
			// Wrap reply in SOCKS5 UDP response header (ATYP=0x01 127.0.0.1:port).
			resp := make([]byte, 0, 10+rn)
			resp = append(resp, 0, 0, 0, 1, 127, 0, 0, 1, byte(port>>8), byte(port))
			resp = append(resp, rbuf[:rn]...)
			_, _ = udpRelay.WriteTo(resp, from)
		}
	}()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [2]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				methods := make([]byte, greet[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if wantUser != "" {
					_, _ = conn.Write([]byte{0x05, 0x02})
					var ah [2]byte
					if _, err := io.ReadFull(conn, ah[:]); err != nil || ah[0] != 0x01 {
						return
					}
					ub := make([]byte, ah[1])
					if _, err := io.ReadFull(conn, ub); err != nil {
						return
					}
					var pl [1]byte
					if _, err := io.ReadFull(conn, pl[:]); err != nil {
						return
					}
					pb := make([]byte, pl[0])
					if _, err := io.ReadFull(conn, pb); err != nil {
						return
					}
					if string(ub) != wantUser || string(pb) != wantPass {
						_, _ = conn.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = conn.Write([]byte{0x01, 0x00})
				} else {
					_, _ = conn.Write([]byte{0x05, 0x00})
				}
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 {
					return
				}
				var dstHost string
				switch req[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					dstHost = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					b := make([]byte, l[0])
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					dstHost = string(b)
				case 0x04:
					var ip [16]byte
					if _, err := io.ReadFull(conn, ip[:]); err != nil {
						return
					}
					dstHost = net.IP(ip[:]).String()
				default:
					return
				}
				var pb [2]byte
				if _, err := io.ReadFull(conn, pb[:]); err != nil {
					return
				}
				if req[1] == 0x03 { // UDP ASSOCIATE
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(udpRelayPort >> 8), byte(udpRelayPort)})
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				if req[1] != 0x01 {
					return
				}
				seenATYP.Store(uint32(req[3]))
				select {
				case seenHost <- dstHost:
				default:
				}
				up, err := net.Dial("tcp", targetTCPAddr)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go io.Copy(up, conn)
				io.Copy(conn, up)
			}(c)
		}
	}()
	return ln.Addr().String(), seenATYP, seenHost
}

func TestSOCKS5TCPDomainAndUDPAssociate(t *testing.T) {
	// Target TCP echo server.
	tcpPort := tcpServer(t, func(c net.Conn) {
		defer c.Close()
		io.Copy(c, c)
	})
	// Target UDP echo server.
	udpTarget, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udpTarget.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteTo(append([]byte("udp:"), buf[:n]...), from)
		}
	}()
	udpPort := udpTarget.LocalAddr().(*net.UDPAddr).Port

	proxyAddr, seenATYP, seenHost := startMockSOCKS5(t, "u1", "p1", net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort)))
	ds, err := NewDeviceStore(DeviceConfig{
		ID:          "phone1",
		Proxy:       "socks5://u1:p1@" + proxyAddr,
		StrictProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&Relay{Origin: page, Refuse: loopbackOnly, Devices: ds})
	defer srv.Close()

	cl := dialPath(t, srv, "/wisp/phone1/")
	// Unresolvable synthetic domain proves zero local DNS leak and ATYP=0x03 forwarding.
	cl.connect(streamTCP, 1, "remote-only.invalid", tcpPort)
	cl.send(pktData, 1, []byte("ping-socks"))
	if p := cl.await(pktData, 1); string(p.payload) != "ping-socks" {
		t.Fatalf("tcp echo = %q", p.payload)
	}
	if got := seenATYP.Load(); got != 0x03 {
		t.Fatalf("SOCKS5 ATYP = %#x, want 0x03", got)
	}
	if h := <-seenHost; h != "remote-only.invalid" {
		t.Fatalf("SOCKS5 dst host = %q", h)
	}
	cl.send(pktClose, 1, []byte{closeNormal})

	// SOCKS5 UDP ASSOCIATE on the same device session.
	cl.connect(streamUDP, 2, "udp-only.invalid", udpPort)
	cl.send(pktData, 2, []byte("dgram"))
	if p := cl.await(pktData, 2); string(p.payload) != "udp:dgram" {
		t.Fatalf("udp echo = %q", p.payload)
	}
	if h := <-seenHost; h != "udp-only.invalid" {
		t.Fatalf("SOCKS5 UDP dst host = %q", h)
	}
}

func TestHTTPConnectDialer(t *testing.T) {
	tcpPort := tcpServer(t, func(c net.Conn) {
		defer c.Close()
		io.Copy(c, c)
	})
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	seenAuth := make(chan string, 1)
	seenTarget := make(chan string, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				seenAuth <- req.Header.Get("Proxy-Authorization")
				seenTarget <- req.Host
				up, err := net.Dial("tcp", target)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go io.Copy(up, br)
				io.Copy(conn, up)
			}(c)
		}
	}()

	ds, err := NewDeviceStore(DeviceConfig{
		ID:          "phone2",
		Proxy:       "http://alice:secret@" + ln.Addr().String(),
		StrictProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&Relay{Origin: page, Refuse: loopbackOnly, Devices: ds})
	defer srv.Close()

	cl := dialPath(t, srv, "/wisp/phone2/")
	cl.connect(streamTCP, 1, "example.invalid", tcpPort)
	cl.send(pktData, 1, []byte("http-tunnel"))
	if p := cl.await(pktData, 1); string(p.payload) != "http-tunnel" {
		t.Fatalf("http connect echo = %q", p.payload)
	}
	if got := <-seenAuth; got != wantAuth {
		t.Fatalf("Proxy-Authorization = %q, want %q", got, wantAuth)
	}
	if got := <-seenTarget; got != "example.invalid:"+strconv.Itoa(tcpPort) {
		t.Fatalf("CONNECT authority = %q", got)
	}
	// UDP over HTTP CONNECT in strict mode must fail closed with 0x48.
	cl.connect(streamUDP, 2, "example.invalid", tcpPort)
	cl.awaitClose(2, closeBlocked)
}

func TestKillSwitchFailClosedNeverFallsBack(t *testing.T) {
	var directHits atomic.Int32
	targetPort := tcpServer(t, func(c net.Conn) {
		directHits.Add(1)
		c.Close()
	})
	// Closed port for dead proxy.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadProxy := deadLn.Addr().String()
	deadLn.Close()

	ds, err := NewDeviceStore(
		DeviceConfig{ID: "strict-dead", Proxy: "socks5://" + deadProxy, StrictProxy: true},
		DeviceConfig{ID: "strict-empty", Proxy: "", StrictProxy: true},
		DeviceConfig{ID: "nonstrict-dead", Proxy: "http://" + deadProxy, StrictProxy: false},
	)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(&Relay{Origin: page, Refuse: loopbackOnly, Devices: ds})
	defer srv.Close()

	// Dead proxy in strict mode -> 0x48, zero direct fallback.
	cl1 := dialPath(t, srv, "/wisp/strict-dead/")
	cl1.connect(streamTCP, 1, "127.0.0.1", targetPort)
	cl1.awaitClose(1, closeBlocked)

	// Missing proxy in strict mode -> 0x48, zero direct fallback.
	cl2 := dialPath(t, srv, "/wisp/strict-empty/")
	cl2.connect(streamTCP, 1, "127.0.0.1", targetPort)
	cl2.awaitClose(1, closeBlocked)

	// Dead proxy even in non-strict mode -> never falls back to direct host IP.
	cl3 := dialPath(t, srv, "/wisp/nonstrict-dead/")
	cl3.connect(streamTCP, 1, "127.0.0.1", targetPort)
	p := cl3.await(pktClose, 1)
	if len(p.payload) != 1 || p.payload[0] == closeNormal {
		t.Fatalf("expected failure close, got %x", p.payload)
	}

	// Unknown device -> 404 Not Found.
	req, _ := http.NewRequest("GET", srv.URL+"/wisp/unknown/", nil)
	for k, v := range map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Origin": page} {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown device status = %d, want 404", res.StatusCode)
	}

	// Default "/" still works directly when Devices is configured.
	clDefault := dialPath(t, srv, "/")
	clDefault.connect(streamTCP, 1, "127.0.0.1", targetPort)
	clDefault.awaitClose(1, closeNormal)

	if hits := directHits.Load(); hits != 1 {
		t.Fatalf("direct target hits = %d, want 1 (only from default /)", hits)
	}
}
