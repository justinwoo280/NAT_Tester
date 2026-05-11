// Package testutil provides in-process fakes used across the test suite.
// The centerpiece is FakeSTUN, a programmable STUN server that emulates
// the four classic NAT scenarios plus configurable mapping/filtering
// behaviors needed to exercise the probe state machine without real
// network egress.
package testutil

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	stunpkg "github.com/justinwoo280/NAT_Tester/pkg/stun"
)

// FakeSTUNOptions controls how FakeSTUN responds.
//
// FakeSTUN listens on FOUR UDP sockets (primary IP/port, primary IP/altPort,
// altIP/primary port, altIP/altPort) on 127.0.0.x loopback addresses, so it
// can fully emulate RFC 5780 CHANGE-REQUEST behavior locally.
//
// The option flags allow tests to ask the fake to:
//   - decline CHANGE-REQUEST entirely (simulate basic STUN)
//   - emit a fixed mapped address regardless of source (simulate a
//     fictional EIM NAT in front of itself)
//   - vary the mapped address per (destination IP) or per (dest IP+port),
//     simulating ADM / APDM / Symmetric behaviors
//   - omit OTHER-ADDRESS (legacy)
type FakeSTUNOptions struct {
	// EmitOtherAddress, when true (default), includes RFC 5780 OTHER-ADDRESS.
	EmitOtherAddress bool

	// AcceptChangeRequest enables CHANGE-REQUEST handling (RFC 3489/5780).
	AcceptChangeRequest bool

	// MappingMode controls what the fake reports as MAPPED-ADDRESS:
	//   "passthrough" (default): the actual source IP:Port observed.
	//   "EIM":  always the same synthetic mapped address.
	//   "ADM":  one mapped address per destination IP.
	//   "APDM": one mapped address per destination (IP, port) pair.
	MappingMode string

	// DropAll discards everything (simulates UDP blocked).
	DropAll bool
}

// FakeSTUN is a four-socket programmable STUN server.
type FakeSTUN struct {
	opts FakeSTUNOptions

	primaryConn *net.UDPConn // primaryIP:primaryPort
	altPortConn *net.UDPConn // primaryIP:altPort
	altIPConn   *net.UDPConn // altIP:primaryPort
	altBothConn *net.UDPConn // altIP:altPort

	// Convenience copies of the LocalAddr() of the sockets above.
	PrimaryAddr *net.UDPAddr
	AltPortAddr *net.UDPAddr
	AltIPAddr   *net.UDPAddr
	AltBothAddr *net.UDPAddr

	// For ADM / APDM modes we deterministically synthesize mapped IPs from
	// a counter: 100.64.X.Y. The mapping cache makes results stable across
	// retries.
	mu       sync.Mutex
	mapCache map[string]*net.UDPAddr

	wg     sync.WaitGroup
	closed chan struct{}
}

// ErrLoopbackUnavailable is returned by StartFakeSTUN when the host
// cannot bind to a second loopback address (commonly the case on macOS
// and Windows, where only 127.0.0.1 is configured by default - in
// contrast to Linux which exposes the entire 127.0.0.0/8 block).
//
// Tests that depend on FakeSTUN should treat this error as a SKIP, not a
// failure, so the same test code remains useful on developer machines
// regardless of OS.
var ErrLoopbackUnavailable = errors.New(
	"testutil: secondary loopback address (127.0.0.2) not bindable; " +
		"this platform may require `sudo ifconfig lo0 alias 127.0.0.2 up`")

// StartFakeSTUN starts a FakeSTUN bound to two distinct loopback IPv4
// addresses (127.0.0.1 and 127.0.0.2) using a SHARED port pair (portA,
// portB) that is identical on both IPs. This shared-port arrangement is
// what real RFC 5780 STUN servers expose via OTHER-ADDRESS, and is required
// so the probe can target (primaryIP:portA), (primaryIP:portB),
// (altIP:portA) and (altIP:portB) for full Mapping-Behavior testing.
//
// Returns the started server and a cleanup func. If the platform does not
// support binding 127.0.0.2 (macOS, Windows), returns ErrLoopbackUnavailable
// so that tests can t.Skip rather than fail.
func StartFakeSTUN(opts FakeSTUNOptions) (*FakeSTUN, func(), error) {
	if opts.MappingMode == "" {
		opts.MappingMode = "passthrough"
	}

	primaryIP := net.IPv4(127, 0, 0, 1)
	altIP := net.IPv4(127, 0, 0, 2)

	// Quick capability probe: can we bind 127.0.0.2 at all? If not, no
	// number of port retries will help — fail fast with a typed error so
	// callers can choose to skip.
	probe, perr := net.ListenUDP("udp4", &net.UDPAddr{IP: altIP, Port: 0})
	if perr != nil {
		return nil, nil, ErrLoopbackUnavailable
	}
	_ = probe.Close()

	pConn, apConn, aiConn, abConn, err := bindMatchedPortPair(primaryIP, altIP, 32)
	if err != nil {
		return nil, nil, err
	}

	f := &FakeSTUN{
		opts:        opts,
		primaryConn: pConn,
		altPortConn: apConn,
		altIPConn:   aiConn,
		altBothConn: abConn,
		PrimaryAddr: pConn.LocalAddr().(*net.UDPAddr),
		AltPortAddr: apConn.LocalAddr().(*net.UDPAddr),
		AltIPAddr:   aiConn.LocalAddr().(*net.UDPAddr),
		AltBothAddr: abConn.LocalAddr().(*net.UDPAddr),
		mapCache:    make(map[string]*net.UDPAddr),
		closed:      make(chan struct{}),
	}

	for _, c := range []*net.UDPConn{pConn, apConn, aiConn, abConn} {
		f.wg.Add(1)
		go f.serve(c)
	}

	cleanup := func() {
		close(f.closed)
		_ = pConn.Close()
		_ = apConn.Close()
		_ = aiConn.Close()
		_ = abConn.Close()
		f.wg.Wait()
	}
	return f, cleanup, nil
}

func (f *FakeSTUN) serve(conn *net.UDPConn) {
	defer f.wg.Done()
	buf := make([]byte, 1500)
	for {
		select {
		case <-f.closed:
			return
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if f.opts.DropAll {
			continue
		}
		f.handle(conn, src, append([]byte(nil), buf[:n]...))
	}
}

func (f *FakeSTUN) handle(conn *net.UDPConn, src *net.UDPAddr, raw []byte) {
	msg, err := stunpkg.Parse(raw)
	if err != nil || msg.Type != stunpkg.MsgBindingRequest {
		return
	}

	// CHANGE-REQUEST handling.
	var changeIP, changePort bool
	if v, ok := msg.Get(stunpkg.AttrChangeRequest); ok {
		changeIP, changePort, _ = stunpkg.DecodeChangeRequest(v)
	}
	if (changeIP || changePort) && !f.opts.AcceptChangeRequest {
		return // simulate non-RFC5780 server
	}

	// Choose the responding socket per CHANGE-REQUEST flags.
	respConn := conn
	switch {
	case changeIP && changePort:
		if eqIPPort(conn.LocalAddr().(*net.UDPAddr), f.PrimaryAddr) {
			respConn = f.altBothConn
		} else if eqIPPort(conn.LocalAddr().(*net.UDPAddr), f.AltPortAddr) {
			respConn = f.altIPConn
		}
	case changeIP:
		if eqIPPort(conn.LocalAddr().(*net.UDPAddr), f.PrimaryAddr) {
			respConn = f.altIPConn
		}
	case changePort:
		if eqIPPort(conn.LocalAddr().(*net.UDPAddr), f.PrimaryAddr) {
			respConn = f.altPortConn
		}
	}

	mapped := f.mappedFor(src, conn.LocalAddr().(*net.UDPAddr))
	reply := buildBindingResponse(msg.TxID, mapped,
		respConn.LocalAddr().(*net.UDPAddr),
		f.opts.EmitOtherAddress, f.AltIPAddr, f.AltPortAddr.Port,
	)
	_, _ = respConn.WriteToUDP(reply, src)
}

// mappedFor returns the synthetic MAPPED-ADDRESS this fake should report,
// based on its MappingMode and the (src, dst) tuple.
func (f *FakeSTUN) mappedFor(src, dst *net.UDPAddr) *net.UDPAddr {
	switch f.opts.MappingMode {
	case "EIM", "passthrough":
		// Constant per-source mapping. For passthrough we just echo src.
		if f.opts.MappingMode == "passthrough" {
			return src
		}
		return f.cachedMapping("EIM", src.String())
	case "ADM":
		key := "ADM:" + src.String() + "->" + dst.IP.String()
		return f.cachedMapping("ADM", key)
	case "APDM":
		key := "APDM:" + src.String() + "->" + dst.String()
		return f.cachedMapping("APDM", key)
	default:
		return src
	}
}

func (f *FakeSTUN) cachedMapping(prefix, key string) *net.UDPAddr {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.mapCache[key]; ok {
		return a
	}
	// Seed the synthetic IP with this fake's primary port so that two
	// independently-running FakeSTUN instances (e.g. the Symmetric NAT
	// regression test) generate disjoint mapped addresses.
	seed := f.PrimaryAddr.Port
	idx := len(f.mapCache) + 1
	a := &net.UDPAddr{
		IP: net.IPv4(100, 64,
			byte(((seed+idx)>>8)&0xff),
			byte((seed+idx)&0xff)),
		Port: 40000 + (seed^idx)&0xffff,
	}
	f.mapCache[key] = a
	return a
}

func eqIPPort(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.IP.Equal(b.IP) && a.Port == b.Port
}

// bindMatchedPortPair attempts to find a (portA, portB) pair such that all
// four sockets (primaryIP:portA, primaryIP:portB, altIP:portA, altIP:portB)
// can be bound. It retries up to `maxAttempts` times.
//
// Returns the four conns in the order: primary, altPort, altIP, altBoth.
func bindMatchedPortPair(primaryIP, altIP net.IP, maxAttempts int) (
	*net.UDPConn, *net.UDPConn, *net.UDPConn, *net.UDPConn, error,
) {
	for i := 0; i < maxAttempts; i++ {
		// Step 1: get two free ports by binding ephemeral on primaryIP.
		p1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: primaryIP, Port: 0})
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("primary p1: %w", err)
		}
		p2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: primaryIP, Port: 0})
		if err != nil {
			_ = p1.Close()
			return nil, nil, nil, nil, fmt.Errorf("primary p2: %w", err)
		}
		portA := p1.LocalAddr().(*net.UDPAddr).Port
		portB := p2.LocalAddr().(*net.UDPAddr).Port

		// Step 2: try to bind the same two ports on altIP.
		a1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: altIP, Port: portA})
		if err != nil {
			_ = p1.Close()
			_ = p2.Close()
			continue
		}
		a2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: altIP, Port: portB})
		if err != nil {
			_ = p1.Close()
			_ = p2.Close()
			_ = a1.Close()
			continue
		}
		// Success: p1=primary:A, p2=altPort, a1=altIP, a2=altBoth.
		return p1, p2, a1, a2, nil
	}
	return nil, nil, nil, nil,
		fmt.Errorf("could not bind matching port pair after %d attempts", maxAttempts)
}

// buildBindingResponse hand-crafts a Binding Success Response containing
// XOR-MAPPED-ADDRESS, RESPONSE-ORIGIN, and (optionally) OTHER-ADDRESS.
func buildBindingResponse(txid stunpkg.TxID, mapped, respOrigin *net.UDPAddr,
	includeOther bool, otherIP *net.UDPAddr, otherPort int) []byte {

	body := []byte{}
	body = appendXorMappedAddress(body, txid, mapped)
	body = appendResponseOrigin(body, respOrigin)
	if includeOther {
		body = appendOtherAddress(body, otherIP, otherPort)
	}

	out := make([]byte, 20, 20+len(body))
	binary.BigEndian.PutUint16(out[0:2], stunpkg.MsgBindingSuccessResp)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(out[4:8], stunpkg.MagicCookie)
	copy(out[8:20], txid[:])
	return append(out, body...)
}

func appendAttr(dst []byte, typ uint16, val []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], typ)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
	dst = append(dst, hdr[:]...)
	dst = append(dst, val...)
	if pad := (4 - len(val)%4) % 4; pad > 0 {
		dst = append(dst, make([]byte, pad)...)
	}
	return dst
}

func appendXorMappedAddress(dst []byte, txid stunpkg.TxID, addr *net.UDPAddr) []byte {
	v := encodeAddress(addr, true, txid)
	return appendAttr(dst, stunpkg.AttrXorMappedAddress, v)
}

func appendResponseOrigin(dst []byte, addr *net.UDPAddr) []byte {
	v := encodeAddress(addr, false, stunpkg.TxID{})
	return appendAttr(dst, stunpkg.AttrResponseOrigin, v)
}

func appendOtherAddress(dst []byte, ip *net.UDPAddr, port int) []byte {
	addr := &net.UDPAddr{IP: ip.IP, Port: port}
	v := encodeAddress(addr, false, stunpkg.TxID{})
	return appendAttr(dst, stunpkg.AttrOtherAddress, v)
}

// encodeAddress encodes an IPv4 (XOR-)MAPPED-ADDRESS value.
func encodeAddress(addr *net.UDPAddr, xor bool, txid stunpkg.TxID) []byte {
	v := make([]byte, 8)
	v[0] = 0
	v[1] = 0x01 // IPv4
	port := uint16(addr.Port)
	ip4 := addr.IP.To4()
	if ip4 == nil {
		ip4 = []byte{0, 0, 0, 0}
	}
	if xor {
		port ^= uint16(stunpkg.MagicCookie >> 16)
		var cb [4]byte
		cb[0] = byte((stunpkg.MagicCookie >> 24) & 0xff)
		cb[1] = byte((stunpkg.MagicCookie >> 16) & 0xff)
		cb[2] = byte((stunpkg.MagicCookie >> 8) & 0xff)
		cb[3] = byte(stunpkg.MagicCookie & 0xff)
		out := make([]byte, 4)
		for i := 0; i < 4; i++ {
			out[i] = ip4[i] ^ cb[i]
		}
		ip4 = out
	}
	binary.BigEndian.PutUint16(v[2:4], port)
	copy(v[4:8], ip4)
	_ = txid
	return v
}
