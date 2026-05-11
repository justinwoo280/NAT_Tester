package probe

import (
	"context"
	"errors"
	"net"

	"github.com/justinwoo280/NAT_Tester/internal/netutil"
	"github.com/justinwoo280/NAT_Tester/pkg/result"
	stunpkg "github.com/justinwoo280/NAT_Tester/pkg/stun"
)

// classicResult is the internal product of runClassic, also feeding the
// behavior stage (which reuses the T1 mapped address).
type classicResult struct {
	verdict       result.ClassicVerdict
	t1Mapped      *net.UDPAddr // mapped seen via primary main address (T1)
	primaryAddr   *net.UDPAddr // primary STUN main address
	primaryOther  *net.UDPAddr // primary STUN OTHER-ADDRESS
	secondaryAddr *net.UDPAddr // any secondary STUN main address
	secondaryMap  *net.UDPAddr // mapped seen via secondary (for symmetric test)
}

// runClassic performs the RFC 3489 Test I / II / III sequence.
//
//	Test I   : Binding Request to primary main, no CHANGE-REQUEST
//	             - no reply  -> UDPBlocked
//	             - mapped == local -> OpenInternet
//	Test II  : CHANGE-REQUEST(ip=1, port=1)
//	             - reply -> FullCone (also implies EIF)
//	Test III : CHANGE-REQUEST(ip=0, port=1)
//	             - reply -> RestrictedCone
//	             - no    -> PortRestrictedCone
//	Symmetric test : Binding Request to secondary STUN, compare mapped.
//	                 If mapped differs from T1 mapped -> Symmetric.
func runClassic(
	ctx context.Context,
	c *stunpkg.Client,
	primary *resolvedServer,
	secondary *resolvedServer,
	localIP string,
) classicResult {

	out := classicResult{
		verdict:      result.ClassicVerdict{NATType: result.ClassicUnknown},
		primaryAddr:  primary.PrimaryAddr,
		primaryOther: primary.OtherAddr,
	}
	evidence := []string{}

	// --- Test I --------------------------------------------------------
	t1Msg, t1Events, t1Err := c.BindingTx(ctx, "T1", primary.PrimaryAddr, nil)
	evidence = appendEventIDs(evidence, t1Events)
	if errors.Is(t1Err, stunpkg.ErrTimeout) || t1Msg == nil {
		out.verdict.NATType = result.ClassicUDPBlocked
		out.verdict.Notes = "Test I: no reply from primary STUN; UDP appears blocked"
		out.verdict.EvidenceEventIDs = evidence
		return out
	}
	mapped, err := stunpkg.MappedAddrOf(t1Msg)
	if err != nil {
		out.verdict.Notes = "Test I: reply has no MAPPED-ADDRESS"
		out.verdict.EvidenceEventIDs = evidence
		return out
	}
	out.t1Mapped = mapped

	// Open internet: mapped address equals local outbound IP and same port.
	if localIP != "" && mapped.IP.String() == localIP {
		// We probably are not behind a NAT. We still run Test II to confirm
		// firewall behavior.
		t2Msg, t2Events, _ := c.BindingTx(ctx, "T2", primary.PrimaryAddr,
			&result.ChangeRequest{ChangeIP: true, ChangePort: true})
		evidence = appendEventIDs(evidence, t2Events)
		if t2Msg != nil {
			out.verdict.NATType = result.ClassicOpenInternet
			out.verdict.Notes = "host has a public IP and accepts unsolicited UDP"
		} else {
			out.verdict.NATType = result.ClassicOpenInternet
			out.verdict.Notes = "host has a public IP; symmetric firewall blocks new senders"
		}
		out.verdict.EvidenceEventIDs = evidence
		return out
	}

	// --- Symmetric test ------------------------------------------------
	// We do this BEFORE Test II because Symmetric verdict trumps cone subtype
	// (CHANGE-REQUEST behavior is undefined for symmetric NATs in practice).
	if secondary != nil {
		out.secondaryAddr = secondary.PrimaryAddr
		s2Msg, s2Events, _ := c.BindingTx(ctx, "T_SYM",
			secondary.PrimaryAddr, nil)
		evidence = appendEventIDs(evidence, s2Events)
		if s2Msg != nil {
			if m2, err := stunpkg.MappedAddrOf(s2Msg); err == nil {
				out.secondaryMap = m2
				if !sameAddr(mapped, m2) {
					out.verdict.NATType = result.ClassicSymmetric
					out.verdict.Notes =
						"mapped address changed when contacting a different server; " +
							"NAT assigns a new mapping per destination endpoint"
					out.verdict.EvidenceEventIDs = evidence
					return out
				}
			}
		}
	}

	// --- Test II : CHANGE-REQUEST(ip=1, port=1) ------------------------
	t2Msg, t2Events, _ := c.BindingTx(ctx, "T2", primary.PrimaryAddr,
		&result.ChangeRequest{ChangeIP: true, ChangePort: true})
	evidence = appendEventIDs(evidence, t2Events)
	if t2Msg != nil {
		out.verdict.NATType = result.ClassicFullCone
		out.verdict.Notes = "received reply from alternate IP+port; NAT permits any source"
		out.verdict.EvidenceEventIDs = evidence
		return out
	}

	// --- Test III : CHANGE-REQUEST(ip=0, port=1) -----------------------
	t3Msg, t3Events, _ := c.BindingTx(ctx, "T3", primary.PrimaryAddr,
		&result.ChangeRequest{ChangeIP: false, ChangePort: true})
	evidence = appendEventIDs(evidence, t3Events)
	if t3Msg != nil {
		out.verdict.NATType = result.ClassicRestrictedCone
		out.verdict.Notes = "alternate port from same IP allowed; NAT filters by IP only"
	} else {
		out.verdict.NATType = result.ClassicPortRestrictedCone
		out.verdict.Notes = "neither alternate IP nor alternate port allowed; NAT filters by IP+port"
	}
	out.verdict.EvidenceEventIDs = evidence
	return out
}

// sameAddr compares two *net.UDPAddr by IP & Port. Nil-safe.
func sameAddr(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.IP.Equal(b.IP) && a.Port == b.Port
}

// appendEventIDs accumulates event IDs from a batch.
func appendEventIDs(into []string, events []result.Event) []string {
	for _, e := range events {
		into = append(into, e.ID)
	}
	return into
}

// _ keeps netutil referenced in this file as we may need address rendering.
var _ = netutil.FormatAddr
