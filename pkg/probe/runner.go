package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/justinwoo280/NAT_Tester/internal/netutil"
	"github.com/justinwoo280/NAT_Tester/pkg/logevt"
	"github.com/justinwoo280/NAT_Tester/pkg/result"
	stunpkg "github.com/justinwoo280/NAT_Tester/pkg/stun"
)

// Run performs a full NAT probe (classic + behavior) and returns a Report.
//
// The probe runs to completion or until ctx / cfg.TotalTimeout fires,
// whichever is first. Partial reports are returned even on timeout so the
// caller (and AI analyzer) can still see what was learned.
func Run(ctx context.Context, cfg Config, rec *logevt.Recorder) (*result.Report, error) {
	if rec == nil {
		return nil, errors.New("probe.Run: nil recorder")
	}
	if len(cfg.Servers) == 0 {
		return nil, errors.New("probe.Run: no STUN servers configured")
	}

	if cfg.TotalTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.TotalTimeout)
		defer cancel()
	}

	startedAt := time.Now().UTC()
	rep := &result.Report{
		ReportVersion: result.ReportVersion,
		StartedAt:     startedAt.Format(time.RFC3339Nano),
		Local: result.LocalInfo{
			Interface:          netutil.PrimaryInterfaceName(),
			LocalIP:            netutil.PrimaryOutboundIP(),
			SourcePort:         cfg.LocalPort,
			SourcePortStrategy: portStrategy(cfg.LocalPort),
		},
		Classic: result.ClassicVerdict{NATType: result.ClassicUnknown},
		Behavior: result.BehaviorVerdict{
			Mapping:     result.MappingUnknown,
			Filtering:   result.FilteringUnknown,
			Hairpinning: result.HairpinUnknown,
		},
	}
	defer func() {
		rep.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
		rep.Events = rec.Snapshot()
	}()

	// Open ONE shared UDP socket. Reusing it across all steps is critical:
	// NAT mapping behavior is observable only when the source endpoint is
	// kept constant across destinations.
	conn, laddr, err := netutil.ListenUDP(cfg.LocalPort)
	if err != nil {
		return rep, err
	}
	defer func() { _ = conn.Close() }()
	rep.Local.SourcePort = laddr.Port

	client := stunpkg.NewClient(conn, rec, stunpkg.ClientOpts{
		Software:      cfg.Software,
		PacketTimeout: cfg.PacketTimeout,
		Retries:       cfg.Retries,
		RetryBackoffs: cfg.RetryBackoffs,
	})

	// Step 1: discover at least one usable behavior-capable server.
	primary, secondary, serverInfos := selectServers(ctx, client, cfg.Servers)
	rep.Servers = serverInfos
	if primary == nil {
		// No reachable server at all: UDP is likely blocked.
		rep.Classic.NATType = result.ClassicUDPBlocked
		rep.Classic.Notes = "no STUN server replied to Binding Request"
		return rep, nil
	}

	// Step 2: classic RFC 3489 detection.
	classify := runClassic(ctx, client, primary, secondary, rep.Local.LocalIP)
	rep.Classic = classify.verdict

	// Step 3: behavior detection (RFC 4787/5780). Requires a behavior-capable
	// primary (must have OTHER-ADDRESS) for filtering tests.
	if primary.OtherAddr != nil {
		bv := runBehavior(ctx, client, primary, secondary, classify)
		rep.Behavior = bv
	} else {
		rep.Behavior.Notes = "primary STUN did not return OTHER-ADDRESS; " +
			"only classic RFC 3489 verdict is available"
	}

	return rep, nil
}

func portStrategy(p int) string {
	if p == 0 {
		return "ephemeral"
	}
	return "fixed"
}

// resolvedServer holds the runtime state of one probed STUN server.
type resolvedServer struct {
	Spec        ServerSpec
	PrimaryAddr *net.UDPAddr // resolved (ip,port)
	OtherAddr   *net.UDPAddr // from OTHER-ADDRESS, may be nil
	MappedSeen  *net.UDPAddr // first observed XOR-MAPPED-ADDRESS
}

// selectServers iterates the configured pool, performs a probe BindingTx
// against each until it finds:
//   - one "primary" with OTHER-ADDRESS (preferred), and
//   - one "secondary" (any other reachable server, used for Symmetric test).
//
// Returns the picks and a populated []ServerInfo for the report.
func selectServers(
	ctx context.Context,
	c *stunpkg.Client,
	pool []ServerSpec,
) (primary, secondary *resolvedServer, infos []result.ServerInfo) {

	infos = make([]result.ServerInfo, 0, len(pool))

	for _, spec := range pool {
		if ctx.Err() != nil {
			break
		}
		info := result.ServerInfo{Host: spec.Host, Port: spec.Port}

		raddr, err := resolveUDP(spec.Host, spec.Port)
		if err != nil {
			info.Error = err.Error()
			infos = append(infos, info)
			continue
		}
		info.PrimaryAddr = netutil.FormatAddr(raddr)

		msg, _, err := c.BindingTx(ctx, "DISCOVER:"+spec.Host, raddr, nil)
		if err != nil || msg == nil {
			if err != nil {
				info.Error = err.Error()
			}
			infos = append(infos, info)
			continue
		}
		info.Reachable = true

		mapped, _ := stunpkg.MappedAddrOf(msg)
		other, _ := stunpkg.OtherAddrOf(msg)
		if other != nil {
			info.OtherAddr = netutil.FormatAddr(other)
			info.SupportsChangeRequest = true
		}

		rs := &resolvedServer{
			Spec:        spec,
			PrimaryAddr: raddr,
			OtherAddr:   other,
			MappedSeen:  mapped,
		}

		if primary == nil && other != nil {
			primary = rs
		} else if secondary == nil {
			secondary = rs
		}
		infos = append(infos, info)

		if primary != nil && secondary != nil {
			// Continue listing remaining configured servers without probing
			// them, so the report still reflects what was configured.
			for _, rest := range pool[len(infos):] {
				infos = append(infos, result.ServerInfo{
					Host: rest.Host, Port: rest.Port,
				})
			}
			break
		}
	}

	// If we never found a behavior-capable server, fall back: use the first
	// reachable one as primary.
	if primary == nil && secondary != nil {
		primary = secondary
		secondary = nil
	}
	return primary, secondary, infos
}

func resolveUDP(host string, port int) (*net.UDPAddr, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return &net.UDPAddr{IP: v4, Port: port}, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address for %s", host)
}
