package probe

import (
	"context"
	"net"

	"github.com/justinwoo280/NAT_Tester/pkg/result"
	stunpkg "github.com/justinwoo280/NAT_Tester/pkg/stun"
)

// runBehavior performs the RFC 4787 / RFC 5780 behavior tests.
//
//   Mapping :
//     M1: BindingTx -> primary.main:PrimaryPort  (re-uses T1 mapped if available)
//     M2: BindingTx -> primary.other (different IP, same port)
//     M3: BindingTx -> primary.other (different IP, different port via OTHER-ADDRESS)
//     If M1.mapped == M2.mapped == M3.mapped -> EIM
//     If M1.mapped == M2.mapped, !=  M3.mapped (or vice versa) -> ADM
//     If all three differ -> APDM
//
//   Filtering (uses CHANGE-REQUEST):
//     F1: CHANGE-REQUEST(ip=1, port=1)  - reply from any source -> EIF
//     F2: CHANGE-REQUEST(ip=0, port=1)  - same IP/diff port    -> ADF
//     If neither: APDF
//
//   Hairpinning:
//     Send a Binding Request to our OWN mapped address (from T1). If we
//     receive it back on the same socket -> Supported; timeout -> NotSupported.
func runBehavior(
	ctx context.Context,
	c *stunpkg.Client,
	primary *resolvedServer,
	secondary *resolvedServer,
	cls classicResult,
) result.BehaviorVerdict {

	out := result.BehaviorVerdict{
		Mapping:     result.MappingUnknown,
		Filtering:   result.FilteringUnknown,
		Hairpinning: result.HairpinUnknown,
	}
	evidence := []string{}

	// =============== Mapping ===============
	// M1 = primary main address. Re-use the t1 mapping observation if we
	// have it (saves a probe), otherwise issue a fresh request.
	var m1Mapped, m2Mapped, m3Mapped *net.UDPAddr
	if cls.t1Mapped != nil {
		m1Mapped = cls.t1Mapped
	} else {
		msg, ev, _ := c.BindingTx(ctx, "MAP-M1", primary.PrimaryAddr, nil)
		evidence = appendEventIDs(evidence, ev)
		if msg != nil {
			m1Mapped, _ = stunpkg.MappedAddrOf(msg)
		}
	}

	// M2: same port (primary.other.IP, primary.PrimaryAddr.Port)
	if primary.OtherAddr != nil {
		m2Target := &net.UDPAddr{
			IP:   primary.OtherAddr.IP,
			Port: primary.PrimaryAddr.Port,
		}
		msg, ev, _ := c.BindingTx(ctx, "MAP-M2", m2Target, nil)
		evidence = appendEventIDs(evidence, ev)
		if msg != nil {
			m2Mapped, _ = stunpkg.MappedAddrOf(msg)
		}

		// M3: full alternate (primary.other.IP, primary.other.Port)
		msg3, ev3, _ := c.BindingTx(ctx, "MAP-M3", primary.OtherAddr, nil)
		evidence = appendEventIDs(evidence, ev3)
		if msg3 != nil {
			m3Mapped, _ = stunpkg.MappedAddrOf(msg3)
		}
	}

	out.Mapping = classifyMapping(m1Mapped, m2Mapped, m3Mapped)

	// =============== Filtering ===============
	// F1: ask for reply from a different IP and port.
	f1Msg, f1Ev, _ := c.BindingTx(ctx, "FILT-F1", primary.PrimaryAddr,
		&result.ChangeRequest{ChangeIP: true, ChangePort: true})
	evidence = appendEventIDs(evidence, f1Ev)
	if f1Msg != nil {
		out.Filtering = result.FilteringEIF
	} else {
		// F2: ask for reply from same IP, different port.
		f2Msg, f2Ev, _ := c.BindingTx(ctx, "FILT-F2", primary.PrimaryAddr,
			&result.ChangeRequest{ChangeIP: false, ChangePort: true})
		evidence = appendEventIDs(evidence, f2Ev)
		if f2Msg != nil {
			out.Filtering = result.FilteringADF
		} else {
			out.Filtering = result.FilteringAPDF
		}
	}

	// =============== Hairpinning ===============
	if m1Mapped != nil {
		hpMsg, hpEv, _ := c.BindingTx(ctx, "HAIRPIN", m1Mapped, nil)
		evidence = appendEventIDs(evidence, hpEv)
		if hpMsg != nil {
			out.Hairpinning = result.HairpinSupported
		} else {
			out.Hairpinning = result.HairpinNotSupported
		}
	}

	out.EvidenceEventIDs = evidence
	_ = secondary // currently unused in behavior stage
	return out
}

// classifyMapping implements the RFC 4787 mapping classification.
//
// M1 and M2 differ ONLY in destination IP (same destination port).
// M3 differs from M2 in destination port (with M3.IP == M2.IP).
//
//	M1 == M2 == M3 -> EIM   (destination has no influence on mapping)
//	M1 == M2 != M3 -> ADM   (mapping per destination IP only - port irrelevant)
//	                          NB: this combination is only legal if M1 == M2,
//	                          since M2/M3 share the same dest IP.
//	M1 != M2, M2 == M3 -> ADM (mapping per destination IP)
//	M1 != M2, M2 != M3 -> APDM (mapping per destination IP+port)
func classifyMapping(m1, m2, m3 *net.UDPAddr) result.MappingBehavior {
	if m1 == nil || m2 == nil {
		return result.MappingUnknown
	}
	eq12 := sameAddr(m1, m2)
	if m3 == nil {
		// Best-effort with two data points.
		if eq12 {
			return result.MappingEIM
		}
		return result.MappingADM
	}
	eq23 := sameAddr(m2, m3)
	switch {
	case eq12 && eq23:
		return result.MappingEIM
	case !eq12 && eq23:
		return result.MappingADM
	case eq12 && !eq23:
		// M1 == M2 but M2 != M3: mapping changes when only dest port
		// differs (with same dest IP). That is precisely APDM.
		return result.MappingAPDM
	default: // !eq12 && !eq23
		return result.MappingAPDM
	}
}
