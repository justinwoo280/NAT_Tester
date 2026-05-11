package stun_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/justinwoo280/NAT_Tester/internal/testutil"
	"github.com/justinwoo280/NAT_Tester/pkg/logevt"
	stunpkg "github.com/justinwoo280/NAT_Tester/pkg/stun"
	"github.com/justinwoo280/NAT_Tester/pkg/result"
)

func newSilentRecorder() *logevt.Recorder {
	return logevt.New(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestClient_BindingTxAgainstFakeSTUN(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "passthrough",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	c := stunpkg.NewClient(conn, newSilentRecorder(), stunpkg.ClientOpts{
		PacketTimeout: 250 * time.Millisecond,
		Retries:       2,
		RetryBackoffs: []time.Duration{20 * time.Millisecond, 40 * time.Millisecond},
	})
	if c.Conn() != conn {
		t.Errorf("Conn() did not return the supplied connection")
	}
	if c.LocalAddrString() == "" {
		t.Errorf("LocalAddrString empty")
	}

	msg, events, err := c.BindingTx(context.Background(), "TEST",
		fake.PrimaryAddr, nil)
	if err != nil {
		t.Fatalf("BindingTx: %v", err)
	}
	if msg == nil {
		t.Fatal("nil message but no error")
	}
	if len(events) < 2 {
		t.Errorf("expected >=2 events (send+recv), got %d", len(events))
	}

	mapped, err := stunpkg.MappedAddrOf(msg)
	if err != nil {
		t.Fatalf("MappedAddrOf: %v", err)
	}
	if mapped == nil || mapped.Port == 0 {
		t.Errorf("bad mapped addr: %v", mapped)
	}

	other, err := stunpkg.OtherAddrOf(msg)
	if err != nil {
		t.Fatalf("OtherAddrOf: %v", err)
	}
	if other == nil {
		t.Errorf("OtherAddrOf returned nil")
	}
}

func TestClient_BindingTxTimeout(t *testing.T) {
	// Bind a UDP socket nobody listens to.
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	dstAddr := dst.LocalAddr().(*net.UDPAddr)
	dst.Close() // free the port immediately so packets get ICMP-rejected/dropped

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	c := stunpkg.NewClient(conn, newSilentRecorder(), stunpkg.ClientOpts{
		PacketTimeout: 80 * time.Millisecond,
		Retries:       2,
		RetryBackoffs: []time.Duration{10 * time.Millisecond, 20 * time.Millisecond},
	})

	_, _, err = c.BindingTx(context.Background(), "T-TIMEOUT", dstAddr, nil)
	if !errors.Is(err, stunpkg.ErrTimeout) {
		t.Errorf("got err=%v want ErrTimeout", err)
	}
}

func TestClient_BindingTxWithChangeRequest(t *testing.T) {
	fake, cleanup, err := testutil.StartFakeSTUN(testutil.FakeSTUNOptions{
		EmitOtherAddress:    true,
		AcceptChangeRequest: true,
		MappingMode:         "passthrough",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := stunpkg.NewClient(conn, newSilentRecorder(), stunpkg.ClientOpts{
		PacketTimeout: 250 * time.Millisecond,
		Retries:       2,
	})
	msg, _, err := c.BindingTx(context.Background(), "T-CR",
		fake.PrimaryAddr,
		&result.ChangeRequest{ChangeIP: true, ChangePort: true})
	if err != nil {
		t.Fatalf("BindingTx with CR: %v", err)
	}
	if msg == nil {
		t.Fatal("nil msg")
	}
}
