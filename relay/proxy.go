// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Aditya Salunkhe

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	deviceIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

	errProxyBlocked = errors.New("proxy connection blocked by policy or kill-switch")
	errProxyNoUDP   = errors.New("http connect proxy does not support udp")
)

// DeviceConfig defines per-device proxy routing loaded from devices.json.
type DeviceConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Proxy       string `json:"proxy,omitempty"`
	StrictProxy bool   `json:"strictProxy,omitempty"`
	KillSwitch  bool   `json:"killSwitch,omitempty"`
}

func (d DeviceConfig) Strict() bool {
	return d.StrictProxy || d.KillSwitch
}

// DeviceStore holds per-device proxy routing rules and reloads from disk when modified.
type DeviceStore struct {
	path    string
	mu      sync.RWMutex
	mtime   time.Time
	devices map[string]DeviceConfig
	loadErr error
}

// NewDeviceStore constructs an in-memory DeviceStore (primarily for tests).
func NewDeviceStore(configs ...DeviceConfig) (*DeviceStore, error) {
	m, err := indexDevices(configs)
	if err != nil {
		return nil, err
	}
	return &DeviceStore{devices: m}, nil
}

// LoadDevicesFile reads devices.json (array or {"devices": [...]}) and watches its mtime for updates.
func LoadDevicesFile(path string) (*DeviceStore, error) {
	ds := &DeviceStore{path: path}
	if err := ds.reload(true); err != nil {
		return nil, err
	}
	return ds, nil
}

func (ds *DeviceStore) reload(force bool) error {
	info, err := os.Stat(ds.path)
	if err != nil {
		return err
	}
	ds.mu.RLock()
	unchanged := !force && info.ModTime().Equal(ds.mtime) && ds.loadErr == nil
	ds.mu.RUnlock()
	if unchanged {
		return nil
	}

	raw, err := os.ReadFile(ds.path)
	if err != nil {
		ds.mu.Lock()
		ds.loadErr = err
		ds.mu.Unlock()
		return err
	}
	configs, err := parseDevicesJSON(raw)
	if err != nil {
		ds.mu.Lock()
		ds.loadErr = err
		ds.mu.Unlock()
		return err
	}
	m, err := indexDevices(configs)
	if err != nil {
		ds.mu.Lock()
		ds.loadErr = err
		ds.mu.Unlock()
		return err
	}
	ds.mu.Lock()
	ds.devices = m
	ds.mtime = info.ModTime()
	ds.loadErr = nil
	ds.mu.Unlock()
	return nil
}

// Lookup returns the DeviceConfig for id, reloading devices.json if modified on disk.
func (ds *DeviceStore) Lookup(id string) (DeviceConfig, bool) {
	if ds == nil {
		return DeviceConfig{}, false
	}
	if ds.path != "" {
		if err := ds.reload(false); err != nil {
			// Fail closed if the config file became unreadable/invalid after startup.
			return DeviceConfig{ID: id, StrictProxy: true}, true
		}
	}
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	dev, ok := ds.devices[id]
	return dev, ok
}

func parseDevicesJSON(raw []byte) ([]DeviceConfig, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []DeviceConfig
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, fmt.Errorf("invalid devices JSON array: %w", err)
		}
		return list, nil
	}
	var wrapper struct {
		Devices []DeviceConfig `json:"devices"`
	}
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err != nil {
		return nil, fmt.Errorf("invalid devices JSON object: %w", err)
	}
	if wrapper.Devices == nil {
		return nil, errors.New("devices JSON must be an array or an object with a \"devices\" array")
	}
	return wrapper.Devices, nil
}

func indexDevices(list []DeviceConfig) (map[string]DeviceConfig, error) {
	m := make(map[string]DeviceConfig, len(list))
	for _, d := range list {
		if !deviceIDRe.MatchString(d.ID) {
			return nil, fmt.Errorf("invalid device id %q", d.ID)
		}
		if d.Proxy != "" {
			if _, err := parseProxyEndpoint(d.Proxy); err != nil {
				return nil, fmt.Errorf("device %q: %w", d.ID, err)
			}
		}
		m[d.ID] = d
	}
	return m, nil
}

// parseWispRoute parses "/", "/wisp/", and "/wisp/<deviceId>/".
func parseWispRoute(path string) (deviceID string, isDeviceRoute bool, ok bool) {
	if path == "/" || path == "/wisp/" {
		return "", false, true
	}
	if !strings.HasPrefix(path, "/wisp/") {
		return "", false, false
	}
	if !strings.HasSuffix(path, "/") {
		return "", true, false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(path, "/wisp/"), "/")
	if id == "" || strings.Contains(id, "/") || !deviceIDRe.MatchString(id) {
		return "", true, false
	}
	return id, true, true
}

type proxyEndpoint struct {
	scheme  string
	host    string
	port    int
	hasAuth bool
	user    string
	pass    string
}

func parseProxyEndpoint(raw string) (*proxyEndpoint, error) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, fmt.Errorf("invalid proxy URL %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	var defPort int
	switch scheme {
	case "socks5", "socks5h":
		defPort = 1080
	case "http":
		defPort = 80
	case "https":
		defPort = 443
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("missing proxy host in %q", raw)
	}
	port := defPort
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid proxy port %q", p)
		}
		port = n
	}
	ep := &proxyEndpoint{scheme: scheme, host: host, port: port}
	if u.User != nil {
		ep.hasAuth = true
		ep.user = u.User.Username()
		ep.pass, _ = u.User.Password()
	}
	return ep, nil
}

// proxyDialer returns a Dial function for the given proxy URL and target policy.
// It never resolves target domain names locally and never falls back to a direct connection.
func proxyDialer(proxyURL string, refuse func(netip.Addr) bool) (func(ctx context.Context, network, host string, port int) (net.Conn, error), error) {
	ep, err := parseProxyEndpoint(proxyURL)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network, host string, port int) (net.Conn, error) {
		if host == "" || len(host) > 255 || port < 1 || port > 65535 {
			return nil, errors.New("invalid target")
		}
		// Block literal refused IP targets before touching the proxy; domain names resolve on the proxy.
		if ip, err := netip.ParseAddr(host); err == nil && refuse != nil && refuse(ip) {
			return nil, errProxyBlocked
		}
		switch ep.scheme {
		case "socks5", "socks5h":
			if network == "udp" {
				return dialSOCKS5UDP(ctx, ep, host, port)
			}
			return dialSOCKS5TCP(ctx, ep, host, port)
		case "http", "https":
			if network == "udp" {
				return nil, errProxyNoUDP
			}
			return dialHTTPConnect(ctx, ep, host, port)
		default:
			return nil, errProxyBlocked
		}
	}, nil
}

func dialSOCKS5Control(ctx context.Context, ep *proxyEndpoint) (net.Conn, error) {
	d := &net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ep.host, strconv.Itoa(ep.port)))
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var greeting []byte
	if ep.hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		conn.Close()
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if resp[0] != 0x05 {
		conn.Close()
		return nil, fmt.Errorf("invalid socks5 version %d", resp[0])
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if !ep.hasAuth || len(ep.user) > 255 || len(ep.pass) > 255 {
			conn.Close()
			return nil, errProxyBlocked
		}
		auth := make([]byte, 0, 3+len(ep.user)+len(ep.pass))
		auth = append(auth, 0x01, byte(len(ep.user)))
		auth = append(auth, ep.user...)
		auth = append(auth, byte(len(ep.pass)))
		auth = append(auth, ep.pass...)
		if _, err := conn.Write(auth); err != nil {
			conn.Close()
			return nil, err
		}
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			conn.Close()
			return nil, err
		}
		if resp[0] != 0x01 || resp[1] != 0x00 {
			conn.Close()
			return nil, errProxyBlocked
		}
	default:
		conn.Close()
		return nil, errProxyBlocked
	}
	return conn, nil
}

func readSOCKS5Reply(conn net.Conn) (host string, port int, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[0] != 0x05 {
		return "", 0, fmt.Errorf("invalid socks5 reply version %d", hdr[0])
	}
	var addrBytes []byte
	switch hdr[3] {
	case 0x01:
		addrBytes = make([]byte, 4)
		if _, err := io.ReadFull(conn, addrBytes); err != nil {
			return "", 0, err
		}
		host = net.IP(addrBytes).String()
	case 0x04:
		addrBytes = make([]byte, 16)
		if _, err := io.ReadFull(conn, addrBytes); err != nil {
			return "", 0, err
		}
		host = net.IP(addrBytes).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return "", 0, err
		}
		addrBytes = make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, addrBytes); err != nil {
			return "", 0, err
		}
		host = string(addrBytes)
	default:
		return "", 0, fmt.Errorf("unsupported socks5 reply atyp %d", hdr[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		return "", 0, err
	}
	port = int(binary.BigEndian.Uint16(pb[:]))
	if hdr[1] != 0x00 {
		return "", 0, socks5ReplyError(hdr[1])
	}
	return host, port, nil
}

func socks5ReplyError(rep byte) error {
	switch rep {
	case 0x02:
		return errProxyBlocked
	case 0x05:
		return syscall.ECONNREFUSED
	case 0x06:
		return proxyTimeoutError{}
	default:
		return fmt.Errorf("socks5 request failed with code 0x%02x", rep)
	}
}

type proxyTimeoutError struct{}

func (proxyTimeoutError) Error() string   { return "proxy request timed out" }
func (proxyTimeoutError) Timeout() bool   { return true }
func (proxyTimeoutError) Temporary() bool { return true }

func dialSOCKS5TCP(ctx context.Context, ep *proxyEndpoint, host string, port int) (net.Conn, error) {
	conn, err := dialSOCKS5Control(ctx, ep)
	if err != nil {
		return nil, err
	}
	req := make([]byte, 0, 7+len(host))
	// Always send ATYP=0x03 (DOMAINNAME) so DNS resolves at the proxy with zero local DNS leak.
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	if _, _, err := readSOCKS5Reply(conn); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func dialSOCKS5UDP(ctx context.Context, ep *proxyEndpoint, targetHost string, targetPort int) (net.Conn, error) {
	ctrl, err := dialSOCKS5Control(ctx, ep)
	if err != nil {
		return nil, err
	}
	// CMD=0x03 (UDP ASSOCIATE) with 0.0.0.0:0 client address.
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := ctrl.Write(req); err != nil {
		ctrl.Close()
		return nil, err
	}
	bndHost, bndPort, err := readSOCKS5Reply(ctrl)
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	if bndPort < 1 || bndPort > 65535 {
		ctrl.Close()
		return nil, errors.New("socks5 udp associate returned port 0")
	}
	if ip, err := netip.ParseAddr(bndHost); err == nil && ip.IsUnspecified() {
		if ta, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok {
			bndHost = ta.IP.String()
		} else {
			bndHost = ep.host
		}
	}
	_ = ctrl.SetDeadline(time.Time{})
	d := &net.Dialer{Timeout: dialTimeout}
	udpConn, err := d.DialContext(ctx, "udp", net.JoinHostPort(bndHost, strconv.Itoa(bndPort)))
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	c := &socks5UDPConn{
		ctrl:       ctrl,
		udp:        udpConn,
		targetHost: targetHost,
		targetPort: uint16(targetPort),
	}
	// RFC 1928: the UDP association terminates when the TCP control connection closes.
	go func() {
		_, _ = io.Copy(io.Discard, ctrl)
		c.Close()
	}()
	return c, nil
}

type socks5UDPConn struct {
	ctrl       net.Conn
	udp        net.Conn
	targetHost string
	targetPort uint16
	closeOnce  sync.Once
}

func (c *socks5UDPConn) Write(p []byte) (int, error) {
	hdr := make([]byte, 0, 7+len(c.targetHost)+len(p))
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x03, byte(len(c.targetHost)))
	hdr = append(hdr, c.targetHost...)
	hdr = binary.BigEndian.AppendUint16(hdr, c.targetPort)
	hdr = append(hdr, p...)
	if _, err := c.udp.Write(hdr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socks5UDPConn) Read(p []byte) (int, error) {
	buf := make([]byte, readSize)
	for {
		n, err := c.udp.Read(buf)
		if err != nil {
			return 0, err
		}
		if n < 4 || buf[2] != 0x00 {
			continue // drop malformed or fragmented UDP relay packets
		}
		off := 4
		switch buf[3] {
		case 0x01:
			off += 4
		case 0x04:
			off += 16
		case 0x03:
			if n < 5 {
				continue
			}
			off += 1 + int(buf[4])
		default:
			continue
		}
		off += 2 // DST.PORT
		if n < off {
			continue
		}
		copied := copy(p, buf[off:n])
		return copied, nil
	}
}

func (c *socks5UDPConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err1 := c.udp.Close()
		err2 := c.ctrl.Close()
		if err1 != nil {
			err = err1
		} else {
			err = err2
		}
	})
	return err
}

func (c *socks5UDPConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *socks5UDPConn) RemoteAddr() net.Addr               { return c.udp.RemoteAddr() }
func (c *socks5UDPConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *socks5UDPConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *socks5UDPConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }

func dialHTTPConnect(ctx context.Context, ep *proxyEndpoint, host string, port int) (net.Conn, error) {
	proxyAddr := net.JoinHostPort(ep.host, strconv.Itoa(ep.port))
	var conn net.Conn
	var err error
	if ep.scheme == "https" {
		d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}}
		conn, err = d.DialContext(ctx, "tcp", proxyAddr)
	} else {
		d := &net.Dialer{Timeout: dialTimeout}
		conn, err = d.DialContext(ctx, "tcp", proxyAddr)
	}
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	authority := net.JoinHostPort(host, strconv.Itoa(port))
	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(authority)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(authority)
	req.WriteString("\r\nProxy-Connection: Keep-Alive\r\n")
	if ep.hasAuth {
		token := base64.StdEncoding.EncodeToString([]byte(ep.user + ":" + ep.pass))
		req.WriteString("Proxy-Authorization: Basic ")
		req.WriteString(token)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		switch resp.StatusCode {
		case http.StatusProxyAuthRequired, http.StatusUnauthorized, http.StatusForbidden:
			return nil, errProxyBlocked
		case http.StatusRequestTimeout, http.StatusGatewayTimeout:
			return nil, proxyTimeoutError{}
		default:
			return nil, fmt.Errorf("http connect failed: %s", resp.Status)
		}
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
