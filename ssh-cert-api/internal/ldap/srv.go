package ldap

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
)

// srvResolver is the subset of *net.Resolver used for SRV discovery. It is an
// interface so tests can inject canned answers without real DNS.
// net.DefaultResolver satisfies it.
type srvResolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// target is one resolved LDAP endpoint: a hostname (trailing dot trimmed) and
// its port.
type target struct {
	host string
	port int
}

// rfc2782Order orders SRV records per RFC 2782 using the default PRNG.
func rfc2782Order(recs []*net.SRV) []target {
	return rfc2782OrderWith(recs, rand.IntN)
}

// rfc2782OrderWith orders SRV records per RFC 2782: ascending Priority, and
// within each equal-Priority tier a weighted-random shuffle whose selection
// probability is proportional to Weight. Per the RFC, weight-0 records are
// placed at the front of their tier before selection, so a weight-0 backup
// retains a small (nonzero) chance regardless of its position in the DNS
// answer. A lone record whose Target is "." means the service is decidedly
// unavailable and yields no targets. Trailing dots are trimmed from each
// Target. intn must behave like math/rand/v2.IntN (returns [0, n)); it is a
// parameter so the weighting is deterministically testable.
func rfc2782OrderWith(recs []*net.SRV, intn func(int) int) []target {
	if len(recs) == 1 && recs[0].Target == "." {
		return nil
	}
	byPrio := map[uint16][]*net.SRV{}
	var prios []uint16
	for _, r := range recs {
		if r.Target == "." {
			continue
		}
		if _, ok := byPrio[r.Priority]; !ok {
			prios = append(prios, r.Priority)
		}
		byPrio[r.Priority] = append(byPrio[r.Priority], r)
	}
	slices.Sort(prios)

	var out []target
	for _, p := range prios {
		for _, r := range weightedShuffle(byPrio[p], intn) {
			out = append(out, target{host: strings.TrimSuffix(r.Target, "."), port: int(r.Port)})
		}
	}
	return out
}

// weightedShuffle returns recs reordered by RFC 2782 weighted selection. Per
// the RFC, on each pick the not-yet-ordered records are arranged with all
// weight-0 records first, then one is chosen by running weight sum against a
// uniform threshold in [0, total].
func weightedShuffle(recs []*net.SRV, intn func(int) int) []*net.SRV {
	remaining := slices.Clone(recs)
	out := make([]*net.SRV, 0, len(remaining))
	for len(remaining) > 0 {
		// RFC 2782: place weight-0 records at the front of the not-yet-ordered
		// set so a zero-weight backup keeps its small selection chance.
		slices.SortStableFunc(remaining, func(a, b *net.SRV) int {
			az, bz := a.Weight == 0, b.Weight == 0
			switch {
			case az && !bz:
				return -1
			case !az && bz:
				return 1
			default:
				return 0
			}
		})
		total := 0
		for _, r := range remaining {
			total += int(r.Weight)
		}
		threshold := intn(total + 1) // [0, total]
		pick := len(remaining) - 1
		run := 0
		for i, r := range remaining {
			run += int(r.Weight)
			if run >= threshold {
				pick = i
				break
			}
		}
		out = append(out, remaining[pick])
		remaining = slices.Delete(remaining, pick, pick+1)
	}
	return out
}

// hostUnderDomain reports whether host is domain or a subdomain of it. Both are
// compared case-insensitively with one trailing dot ignored, and a match needs
// a dot boundary: "evilcorp.example.com" is not under "corp.example.com". A
// host with an empty label (leading dot, "..") never matches.
func hostUnderDomain(host, domain string) bool {
	h, d := normalizeDNSName(host), normalizeDNSName(domain)
	if h == "" || d == "" || strings.HasPrefix(h, ".") || strings.Contains(h, "..") || strings.HasSuffix(h, ".") {
		return false
	}
	return h == d || strings.HasSuffix(h, "."+d)
}

// normalizeDNSName lower-cases name and drops a single trailing dot.
func normalizeDNSName(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// filterSRVRecords keeps only the records whose Target lies under one of
// domains. DNS chooses SRV targets, and the TLS server name follows the target,
// so an unfiltered answer lets whoever can forge it pick the identity the
// directory connection is verified against: a host holding a publicly trusted
// certificate for its own name would pass verification when no ca_file pins the
// directory CA. The "." target (RFC 2782 "service unavailable") is kept so
// rfc2782Order still treats it as such. Each rejected target is logged.
func filterSRVRecords(backend string, recs []*net.SRV, domains []string) []*net.SRV {
	kept := make([]*net.SRV, 0, len(recs))
	for _, r := range recs {
		if r.Target == "." || slices.ContainsFunc(domains, func(d string) bool { return hostUnderDomain(r.Target, d) }) {
			kept = append(kept, r)
			continue
		}
		slog.Warn("ldap.srv.target_rejected",
			"backend", backend,
			"target", r.Target,
			"domain", strings.Join(domains, ","))
	}
	return kept
}
