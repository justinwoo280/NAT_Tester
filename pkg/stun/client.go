package stun

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/justinwoo280/NAT_Tester/internal/netutil"
	"github.com/justinwoo280/NAT_Tester/pkg/logevt"
	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

// Client wraps a *net.UDPConn and performs Binding transactions, recording
// each send/recv (or timeout) as a structured event via logevt.Recorder.
type Client struct {
	conn   *net.UDPConn
	rec    *logevt.Recorder
	soft   string
	pktTO  time.Duration
	tries  int
	backs  []time.Duration
}

// ClientOpts configures a Client.
type ClientOpts struct {
	Software       string
	PacketTimeout  time.Duration
	Retries        int
	RetryBackoffs  []time.Duration
}

// NewClient binds the conn and recorder. The conn must be a UDP socket
// already opened (so multiple steps can share the same source port).
func NewClient(conn *net.UDPConn, rec *logevt.Recorder, opts ClientOpts) *Client {
	if opts.PacketTimeout <= 0 {
		opts.PacketTimeout = 500 * time.Millisecond
	}
	if opts.Retries <= 0 {
		opts.Retries = 3
	}
	if len(opts.RetryBackoffs) == 0 {
		opts.RetryBackoffs = []time.Duration{
			500 * time.Millisecond,
			1 * time.Second,
			2 * time.Second,
		}
	}
	if opts.Software == "" {
		opts.Software = "NAT_Tester/0.1"
	}
	return &Client{
		conn:  conn,
		rec:   rec,
		soft:  opts.Software,
		pktTO: opts.PacketTimeout,
		tries: opts.Retries,
		backs: opts.RetryBackoffs,
	}
}

// Conn returns the underlying UDP connection (so callers can read
// LocalAddr or share it across probe steps).
func (c *Client) Conn() *net.UDPConn { return c.conn }

// LocalAddrString returns the local "ip:port" of the socket.
func (c *Client) LocalAddrString() string {
	return netutil.FormatAddr(c.conn.LocalAddr())
}

// BindingTx performs a single Binding Request transaction against `remote`.
//
// step is a short tag (e.g. "T1", "MAP-S1P1") used in the event log.
// changeReq is optional - pass nil to omit CHANGE-REQUEST.
//
// Returns the parsed reply Message and the recorded send/recv events.
// If no reply arrives within tries*pktTO (with backoffs), returns a
// timeout event and (nil, ErrTimeout).
func (c *Client) BindingTx(
	ctx context.Context,
	step string,
	remote *net.UDPAddr,
	changeReq *result.ChangeRequest,
) (*Message, []result.Event, error) {

	b := NewBuilder(MsgBindingRequest).AddSoftware(c.soft)
	if changeReq != nil {
		b.AddChangeRequest(changeReq.ChangeIP, changeReq.ChangePort)
	}
	raw := b.Build()
	txid := b.TxID()

	sendEvent := result.Event{
		Step:       step,
		Dir:        "send",
		LocalAddr:  c.LocalAddrString(),
		RemoteAddr: netutil.FormatAddr(remote),
		TxID:       txid.String(),
		MsgType:    MsgTypeName(MsgBindingRequest),
		Attrs: result.EventAttrs{
			Software:      c.soft,
			ChangeRequest: changeReq,
		},
		RawHex: hex.EncodeToString(raw),
	}
	events := []result.Event{}

	var lastErr error
	for attempt := 0; attempt < c.tries; attempt++ {
		// Honor cancellation.
		if err := ctx.Err(); err != nil {
			return nil, events, err
		}

		// Send.
		if _, err := c.conn.WriteToUDP(raw, remote); err != nil {
			lastErr = fmt.Errorf("send: %w", err)
			continue
		}
		sentAt := time.Now()
		se := sendEvent
		se.Note = fmt.Sprintf("attempt=%d", attempt+1)
		events = append(events, c.rec.Record(se))

		// Wait for reply with this attempt's timeout.
		_ = c.conn.SetReadDeadline(time.Now().Add(c.pktTO))
		buf := make([]byte, 1500)
		n, raddr, rerr := c.conn.ReadFromUDP(buf)
		if rerr != nil {
			lastErr = rerr
			// Backoff before retry (unless last attempt).
			if attempt < c.tries-1 {
				bk := c.backoff(attempt)
				select {
				case <-ctx.Done():
					return nil, events, ctx.Err()
				case <-time.After(bk):
				}
			}
			continue
		}
		rttMs := time.Since(sentAt).Milliseconds()
		msg, perr := Parse(buf[:n])
		if perr != nil {
			lastErr = fmt.Errorf("parse: %w", perr)
			continue
		}
		if msg.TxID != txid {
			// Stray packet; ignore and keep waiting in next attempt.
			lastErr = errors.New("txid mismatch")
			continue
		}

		recv := result.Event{
			Step:       step,
			Dir:        "recv",
			LocalAddr:  c.LocalAddrString(),
			RemoteAddr: netutil.FormatAddr(raddr),
			TxID:       msg.TxID.String(),
			MsgType:    MsgTypeName(msg.Type),
			Attrs:      attrsFromMessage(msg),
			RTTMs:      rttMs,
			RawHex:     hex.EncodeToString(msg.Raw),
		}
		events = append(events, c.rec.Record(recv))
		return msg, events, nil
	}

	timeout := result.Event{
		Step:       step,
		Dir:        "timeout",
		LocalAddr:  c.LocalAddrString(),
		RemoteAddr: netutil.FormatAddr(remote),
		TxID:       txid.String(),
		MsgType:    MsgTypeName(MsgBindingRequest),
		Note:       fmt.Sprintf("no reply after %d attempts: %v", c.tries, lastErr),
	}
	events = append(events, c.rec.Record(timeout))
	return nil, events, ErrTimeout
}

func (c *Client) backoff(attempt int) time.Duration {
	if attempt < len(c.backs) {
		return c.backs[attempt]
	}
	return c.backs[len(c.backs)-1]
}

// ErrTimeout indicates no reply arrived within the configured budget.
var ErrTimeout = errors.New("stun: no reply (timeout)")

// attrsFromMessage projects the attributes we care about into result.EventAttrs.
func attrsFromMessage(m *Message) result.EventAttrs {
	out := result.EventAttrs{}
	if v, ok := m.Get(AttrMappedAddress); ok {
		if a, err := DecodeAddress(v, false, m.TxID); err == nil {
			out.MappedAddress = netutil.FormatAddr(a)
		}
	}
	if v, ok := m.Get(AttrXorMappedAddress); ok {
		if a, err := DecodeAddress(v, true, m.TxID); err == nil {
			out.XorMappedAddress = netutil.FormatAddr(a)
		}
	}
	if v, ok := m.Get(AttrSourceAddress); ok {
		if a, err := DecodeAddress(v, false, m.TxID); err == nil {
			out.SourceAddress = netutil.FormatAddr(a)
		}
	}
	if v, ok := m.Get(AttrChangedAddress); ok {
		if a, err := DecodeAddress(v, false, m.TxID); err == nil {
			out.ChangedAddress = netutil.FormatAddr(a)
		}
	}
	if v, ok := m.Get(AttrResponseOrigin); ok {
		if a, err := DecodeAddress(v, false, m.TxID); err == nil {
			out.ResponseOrigin = netutil.FormatAddr(a)
		}
	}
	if v, ok := m.Get(AttrOtherAddress); ok {
		if a, err := DecodeAddress(v, false, m.TxID); err == nil {
			out.OtherAddress = netutil.FormatAddr(a)
		}
	}
	if v, ok := m.Get(AttrSoftware); ok {
		out.Software = string(v)
	}
	if v, ok := m.Get(AttrChangeRequest); ok {
		if cip, cport, err := DecodeChangeRequest(v); err == nil {
			out.ChangeRequest = &result.ChangeRequest{ChangeIP: cip, ChangePort: cport}
		}
	}
	return out
}

// MappedAddrOf returns the best mapped address from a parsed Binding
// success response, preferring XOR-MAPPED-ADDRESS.
func MappedAddrOf(m *Message) (*net.UDPAddr, error) {
	if v, ok := m.Get(AttrXorMappedAddress); ok {
		return DecodeAddress(v, true, m.TxID)
	}
	if v, ok := m.Get(AttrMappedAddress); ok {
		return DecodeAddress(v, false, m.TxID)
	}
	return nil, errors.New("stun: no mapped address in reply")
}

// OtherAddrOf returns the OTHER-ADDRESS (RFC 5780) or CHANGED-ADDRESS
// (RFC 3489) - i.e. the "alternate" server endpoint.
func OtherAddrOf(m *Message) (*net.UDPAddr, error) {
	if v, ok := m.Get(AttrOtherAddress); ok {
		return DecodeAddress(v, false, m.TxID)
	}
	if v, ok := m.Get(AttrChangedAddress); ok {
		return DecodeAddress(v, false, m.TxID)
	}
	return nil, errors.New("stun: no OTHER-ADDRESS / CHANGED-ADDRESS")
}
