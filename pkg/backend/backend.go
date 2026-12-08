// Package backend answers DNS queries: authoritatively from the loaded zones,
// and by forwarding to upstream resolvers for clients the recursion policy admits.
package backend

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/mulgadc/northstar/pkg/config"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

type Handler struct {
	Conf     *config.Config
	Upstream *Upstream
	// Recursion gates who may have a query forwarded upstream. A nil policy
	// refuses everyone, so a Handler built without one is authoritative-only.
	Recursion *RecursionPolicy
	inst      *instruments
	// afterResolve, when set, runs between the zone choice and the record reads.
	afterResolve func()
	// beforeSend, when set, runs between building a reply and sending it.
	beforeSend func()
}

// maxFencedBuilds bounds how often a reply is built again because a protected
// zone it read changed before it was sent.
const maxFencedBuilds = 3

// fencesKey carries the *[]config.Fence that serve fills for one reply.
type fencesKey struct{}

func addFence(ctx context.Context, f *config.Fence) {
	if fs, ok := ctx.Value(fencesKey{}).(*[]config.Fence); ok && f != nil {
		*fs = append(*fs, *f)
	}
}

// NewHandler constructs a Handler wired for OTel metrics/traces bound to the
// current global meter/tracer (see bluebottle/pkg/otelsetup.Init), and threads the same
// instruments into upstream so forwarder spans/metrics share one tracer.
func NewHandler(conf *config.Config, upstream *Upstream, recursion *RecursionPolicy) *Handler {
	inst := newInstruments()
	if upstream != nil {
		upstream.inst = inst
	}
	return &Handler{Conf: conf, Upstream: upstream, Recursion: recursion, inst: inst}
}

// ServeDNS implements dns.Handler for the UDP/TCP/DoT listeners, which pass no
// context, so each query roots a new trace here. DoH instead calls
// ServeDNSContext directly with a context extracted from inbound HTTP headers.
func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	h.ServeDNSContext(context.Background(), w, r)
}

// ServeDNSContext handles one query given a caller-supplied context. It starts
// the query span and timer, delegates to serve for response construction,
// writes the reply, then records metrics and span attributes from the final
// response — the single place the outcome of all of ServeDNS's ~10 return
// points is observed.
func (h *Handler) ServeDNSContext(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	ctx, span := h.inst.tracerOrGlobal().Start(ctx, "dns.query")
	defer span.End()

	transport := transportFromWriter(w)

	resp := h.build(ctx, w, r)

	elapsed := time.Since(start)
	rcode := resp.Rcode
	outcome := outcomeAttr(rcode)

	countAttrs := []attribute.KeyValue{rcodeAttr(rcode), attribute.String("transport", transport), outcome, attribute.Bool("authoritative", resp.Authoritative)}
	durationAttrs := []attribute.KeyValue{attribute.String("transport", transport), outcome}

	span.SetAttributes(
		attribute.String("network.transport", transport),
		attribute.Int("dns.response.rcode", rcode),
		attribute.Bool("dns.authoritative", resp.Authoritative),
		attribute.Int("dns.answer.count", len(resp.Answer)),
	)
	if len(r.Question) > 0 {
		q := r.Question[0]
		countAttrs = append(countAttrs, qtypeAttr(q.Qtype))
		durationAttrs = append(durationAttrs, qtypeAttr(q.Qtype))
		span.SetAttributes(
			attribute.String("dns.question.name", q.Name),
			attribute.String("dns.question.type", dns.TypeToString[q.Qtype]),
			attribute.String("dns.question.class", dns.ClassToString[q.Qclass]),
		)
	}
	if rcode == dns.RcodeServerFailure {
		span.SetStatus(codes.Error, dns.RcodeToString[rcode])
	}

	h.inst.recordQuery(ctx, countAttrs, durationAttrs, elapsed)
}

// build serves r and sends the reply. A reply that read a protected zone is
// sent only while that zone still serves the version it read; otherwise it is
// built again, and after maxFencedBuilds tries the client gets SERVFAIL.
func (h *Handler) build(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) *dns.Msg {
	for range maxFencedBuilds {
		var fences []config.Fence
		resp := h.serve(context.WithValue(ctx, fencesKey{}, &fences), w, r)
		if h.beforeSend != nil {
			h.beforeSend()
		}
		if h.Conf.Send(fences, func() { writeResponse(w, resp) }) {
			return resp
		}
		slog.Debug("protected zone changed before the reply was sent", "fences", fences)
	}
	resp := new(dns.Msg)
	resp.SetRcode(r, dns.RcodeServerFailure)
	writeResponse(w, resp)
	return resp
}

// serve builds the response for one query and returns the message to write.
// ServeDNSContext writes the reply and records metrics/span attrs from the
// result, so every return point here returns the final *dns.Msg instead of
// writing directly.
func (h *Handler) serve(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) *dns.Msg {
	msg := dns.Msg{}
	msg.SetReply(r)

	if len(r.Question) == 0 {
		return &msg
	}

	// Two names, deliberately. domain is the question exactly as the client
	// spelled it and is what every answer RR echoes back: DNS 0x20 resolvers
	// (Google Public DNS among them) randomise the case on the way out and
	// discard any reply whose case does not match, so normalising it here would
	// make us unresolvable for them. lookupName is the canonical form and is the
	// only thing that may be used as a map key or compared against stored state.
	domain := msg.Question[0].Name
	lookupName := config.CanonicalFQDN(domain)
	qtype := r.Question[0].Qtype
	qclass := r.Question[0].Qclass

	slog.Debug("DNS request", "domain", domain, "client", w.RemoteAddr().String(), "type", qtype)

	// Advertise recursion only to clients that would actually get it, so we do
	// not invite queries we intend to refuse. Decided once here because the
	// refusal below and this flag must never disagree.
	recursionAllowed := h.Recursion.Allows(clientAddr(w))
	msg.RecursionAvailable = recursionAllowed

	// Handle EDNS0
	var clientBufSize uint16 = 512
	if opt := r.IsEdns0(); opt != nil {
		clientBufSize = max(opt.UDPSize(), 512)
		// Echo EDNS0 OPT in response
		ednsOpt := new(dns.OPT)
		ednsOpt.Hdr.Name = "."
		ednsOpt.Hdr.Rrtype = dns.TypeOPT
		ednsOpt.SetUDPSize(4096)
		msg.Extra = append(msg.Extra, ednsOpt)
	}

	// One read picks the zone. A protected zone with no acceptable version
	// loaded is not answered from an older copy, a parent zone or upstream.
	zone, isAuth, held, fence := h.Conf.ResolveFence(lookupName)
	addFence(ctx, fence)
	if held {
		slog.Debug("protected zone not loaded", "domain", domain)
		msg.SetRcode(r, dns.RcodeServerFailure)
		return &msg
	}
	if h.afterResolve != nil {
		h.afterResolve()
	}

	records, cname := h.find(zone, isAuth, lookupName, qtype, qclass)
	if cname != nil {
		h.answerCNAME(ctx, w, r, &msg, domain, cname)
		return fitUDP(w, &msg, clientBufSize)
	}

	if len(records) == 0 {
		if isAuth {
			// SOA queries always return the generated SOA in answer section
			if qtype == dns.TypeSOA {
				msg.Authoritative = true
				msg.Answer = []dns.RR{h.SOA(domain, zone)}
				return &msg
			}
			// We are authoritative: check if name exists with other types (NODATA vs NXDOMAIN)
			if h.Conf.NameExists(lookupName) {
				// Name exists but no records for this type → NOERROR (NODATA)
				msg.SetRcode(r, dns.RcodeSuccess)
			} else {
				// Name doesn't exist → NXDOMAIN
				msg.SetRcode(r, dns.RcodeNameError)
			}
			msg.Authoritative = true
			msg.Ns = []dns.RR{h.SOA(domain, zone)}
		} else {
			// Not our zone → recurse to the configured upstream forwarders, but
			// only for clients the policy trusts. Recursing for anyone makes a
			// public authoritative server an open resolver, so an untrusted
			// client is REFUSED here even when forwarders are configured.
			if !recursionAllowed {
				h.inst.recordRecursionRefused(ctx)
				slog.Debug("recursion refused", "domain", domain, "client", w.RemoteAddr().String())
				msg.SetRcode(r, dns.RcodeRefused)
				msg.RecursionAvailable = false
				return &msg
			}
			// With no forwarders configured we refuse (air-gap safe).
			if h.Upstream != nil && h.Upstream.HasServers() {
				if resp, err := h.Upstream.Exchange(ctx, r); err == nil && resp != nil {
					resp.Id = r.Id
					// Over UDP, trim to the client's advertised buffer; if the
					// full answer doesn't fit, Truncate sets TC so the client
					// retries over TCP. Over TCP the full answer is returned.
					if isUDP(w) {
						resp.Truncate(int(clientBufSize))
					}
					return resp
				}
				slog.Debug("recursion failed", "domain", domain)
				msg.SetRcode(r, dns.RcodeServerFailure)
			} else {
				msg.SetRcode(r, dns.RcodeRefused)
			}
		}
		return &msg
	}

	// We have records — build response
	msg.Authoritative = true

	for i := range records {
		record := &records[i]

		switch qtype {
		case dns.TypeAAAA:
			if record.Type == dns.TypeAAAA {
				msg.Answer = append(msg.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: domain, Rrtype: dns.TypeAAAA, Class: record.Class, Ttl: record.TTL},
					AAAA: net.ParseIP(record.Address),
				})
			}

		case dns.TypeA:
			if record.Type == dns.TypeA {
				msg.Answer = append(msg.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: domain, Rrtype: dns.TypeA, Class: record.Class, Ttl: record.TTL},
					A:   net.ParseIP(record.Address),
				})
			}

		case dns.TypeCNAME:
			if record.Type == dns.TypeCNAME {
				msg.Answer = append(msg.Answer, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: domain, Rrtype: dns.TypeCNAME, Class: record.Class, Ttl: record.TTL},
					Target: record.Address,
				})
			}

		case dns.TypeSOA:
			msg.Answer = []dns.RR{h.SOA(domain, zone)}

		case dns.TypeTXT:
			if record.Type == dns.TypeTXT {
				msg.Answer = append(msg.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: domain, Rrtype: dns.TypeTXT, Class: record.Class, Ttl: record.TTL},
					Txt: txtStrings(record),
				})
			}

		case dns.TypeMX:
			if record.Type == dns.TypeMX {
				msg.Answer = append(msg.Answer, &dns.MX{
					Hdr:        dns.RR_Header{Name: domain, Rrtype: dns.TypeMX, Class: record.Class, Ttl: record.TTL},
					Preference: record.Preference,
					Mx:         record.Address,
				})

				extra := h.lookupExtra(ctx, record.Address, dns.TypeA, qclass)
				msg.Extra = append(msg.Extra, extra...)
			}

		case dns.TypeNS:
			if record.Type == dns.TypeNS {
				msg.Answer = append(msg.Answer, &dns.NS{
					Hdr: dns.RR_Header{Name: domain, Rrtype: dns.TypeNS, Class: record.Class, Ttl: record.TTL},
					Ns:  record.Address,
				})

				extra := h.lookupExtra(ctx, record.Address, dns.TypeA, qclass)
				msg.Extra = append(msg.Extra, extra...)
			}

		case dns.TypeSRV:
			if record.Type == dns.TypeSRV {
				msg.Answer = append(msg.Answer, &dns.SRV{
					Hdr:      dns.RR_Header{Name: domain, Rrtype: dns.TypeSRV, Class: record.Class, Ttl: record.TTL},
					Priority: record.Priority,
					Weight:   record.Weight,
					Port:     record.Port,
					Target:   record.Address,
				})

				extra := h.lookupExtra(ctx, record.Address, dns.TypeA, qclass)
				msg.Extra = append(msg.Extra, extra...)
			}

		case dns.TypeCAA:
			if record.Type == dns.TypeCAA {
				msg.Answer = append(msg.Answer, &dns.CAA{
					Hdr:   dns.RR_Header{Name: domain, Rrtype: dns.TypeCAA, Class: record.Class, Ttl: record.TTL},
					Flag:  record.CAAFlag,
					Tag:   record.CAATag,
					Value: record.Address,
				})
			}

		case dns.TypePTR:
			if record.Type == dns.TypePTR {
				msg.Answer = append(msg.Answer, &dns.PTR{
					Hdr: dns.RR_Header{Name: domain, Rrtype: dns.TypePTR, Class: record.Class, Ttl: record.TTL},
					Ptr: record.Address,
				})
			}

		default:
			msg.SetRcode(r, dns.RcodeRefused)
		}
	}

	// If we built answers, add NS authority section
	if len(msg.Answer) > 0 && isAuth {
		h.addNSAuthority(&msg, zone, qclass)
	}

	// If we somehow ended up with no answers despite having records
	if len(msg.Answer) == 0 && isAuth {
		msg.SetRcode(r, dns.RcodeSuccess)
		msg.Ns = []dns.RR{h.SOA(domain, zone)}
	}

	return fitUDP(w, &msg, clientBufSize)
}

// fitUDP sets TC and drops the answer when a UDP reply would exceed the
// client's buffer, so the client retries over TCP.
func fitUDP(w dns.ResponseWriter, msg *dns.Msg, clientBufSize uint16) *dns.Msg {
	if isUDP(w) && msg.Len() > int(clientBufSize) {
		msg.Truncated = true
		msg.Answer = nil
		msg.Ns = nil
		// Keep Extra (EDNS0 OPT)
	}
	return msg
}

// find returns zone's records of qtype at name, else at its wildcard. Where it
// finds a CNAME instead it returns that, since a name holding a CNAME holds no
// other data (RFC 1034 §3.6.2).
func (h *Handler) find(zone string, isAuth bool, name string, qtype, qclass uint16) ([]config.Records, *config.Records) {
	if !isAuth {
		return nil, nil
	}
	names := []string{name}
	if w := wildcardFor(name, zone); w != "" && w != name {
		names = append(names, w)
	}
	for _, n := range names {
		if rs := h.Conf.ZoneRecords(zone, config.DomainLookup{Domain: n, Type: qtype, Class: qclass}); len(rs) > 0 {
			return rs, nil
		}
		if qtype == dns.TypeCNAME {
			continue
		}
		if rs := h.Conf.ZoneRecords(zone, config.DomainLookup{Domain: n, Type: dns.TypeCNAME, Class: qclass}); len(rs) > 0 {
			return nil, &rs[0]
		}
	}
	return nil, nil
}

// cnameDepthKey carries how many CNAMEs answerCNAME has followed.
type cnameDepthKey struct{}

const maxCNAMEChain = 8

// answerCNAME answers with the CNAME, then with the target's answer as this
// server would give it. A stub resolver gets the whole chain, and the recursion
// policy still decides whether an out-of-zone target is resolved.
func (h *Handler) answerCNAME(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, msg *dns.Msg, domain string, cname *config.Records) {
	target := dns.Fqdn(cname.Address)
	msg.Authoritative = true
	msg.Answer = append(msg.Answer, &dns.CNAME{
		Hdr:    dns.RR_Header{Name: domain, Rrtype: dns.TypeCNAME, Class: cname.Class, Ttl: cname.TTL},
		Target: target,
	})

	depth, _ := ctx.Value(cnameDepthKey{}).(int)
	if depth >= maxCNAMEChain {
		return
	}
	sub := new(dns.Msg)
	sub.SetQuestion(target, r.Question[0].Qtype)
	sub.Question[0].Qclass = r.Question[0].Qclass
	sub.RecursionDesired = r.RecursionDesired
	sub.SetEdns0(dns.MaxMsgSize, false)
	resp := h.serve(context.WithValue(ctx, cnameDepthKey{}, depth+1), w, sub)
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return
	}
	msg.Rcode = resp.Rcode
	msg.Answer = append(msg.Answer, resp.Answer...)
	if len(resp.Answer) == 0 {
		msg.Ns = resp.Ns
	}
}

func (h *Handler) lookupExtra(ctx context.Context, address string, qtype uint16, qclass uint16) []dns.RR {
	// Canonical because address is an RDATA target straight from a zone file,
	// so its case is whatever the operator typed, while record keys are stored
	// canonically. A mismatch here silently drops the glue rather than failing.
	address = config.CanonicalFQDN(address)

	// Lookup A records for the given address (glue records)
	records, fence := h.Conf.Glue(address, qtype, qclass)
	addFence(ctx, fence)

	var extra []dns.RR
	for _, r := range records {
		if config.CanonicalFQDN(r.Domain) == address && r.Type == dns.TypeA {
			extra = append(extra, &dns.A{
				Hdr: dns.RR_Header{Name: r.Domain, Rrtype: dns.TypeA, Class: r.Class, Ttl: r.TTL},
				A:   net.ParseIP(r.Address),
			})
		}
		if config.CanonicalFQDN(r.Domain) == address && r.Type == dns.TypeAAAA {
			extra = append(extra, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: r.Domain, Rrtype: dns.TypeAAAA, Class: r.Class, Ttl: r.TTL},
				AAAA: net.ParseIP(r.Address),
			})
		}
	}

	return extra
}

// addNSAuthority adds NS records to the authority section of the response.
func (h *Handler) addNSAuthority(msg *dns.Msg, zone string, qclass uint16) {
	zoneFQDN := config.CanonicalFQDN(zone)
	nsLookup := config.DomainLookup{Domain: zoneFQDN, Type: dns.TypeNS, Class: qclass}

	for _, ns := range h.Conf.ZoneRecords(zone, nsLookup) {
		if ns.Type == dns.TypeNS {
			msg.Ns = append(msg.Ns, &dns.NS{
				Hdr: dns.RR_Header{Name: zoneFQDN, Rrtype: dns.TypeNS, Class: ns.Class, Ttl: ns.TTL},
				Ns:  ns.Address,
			})
		}
	}
}

func (h *Handler) lookupSOA(domain string) string {
	h.Conf.Mu.RLock()
	defer h.Conf.Mu.RUnlock()

	soa := h.Conf.Domain[config.CanonicalZone(domain)].SOA
	if soa == "" {
		soa = fmt.Sprintf("ns.%s.", domain)
	}
	return soa
}

// SOA generates a SOA record. Uses the zone's Modified timestamp for serial
// to ensure resolvers detect zone changes.
func (h *Handler) SOA(domain string, zone string) dns.RR {
	soaName := domain
	if zone != "" {
		soaName = config.CanonicalFQDN(zone)
	}

	// Use zone Modified timestamp for serial (monotonically increases on changes)
	var serial uint32
	h.Conf.Mu.RLock()
	d, ok := h.Conf.Domain[config.CanonicalZone(zone)]
	h.Conf.Mu.RUnlock()
	if ok && d.SOARecord != "" {
		rr, err := dns.NewRR(fmt.Sprintf("%s %d IN SOA %s", soaName, d.SOATTL, d.SOARecord))
		if err == nil && rr != nil {
			return rr
		}
		slog.Warn("zone SOA record is invalid, serving a synthesised SOA", "zone", zone, "err", err)
	}
	if ok && !d.Modified.IsZero() {
		serial = uint32(d.Modified.Unix()) //nolint:gosec // G115: SOA serial is uint32 per RFC 1035; second-resolution wrap is acceptable
	}

	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: soaName, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:      h.lookupSOA(zone),
		Mbox:    "hostmaster." + soaName,
		Serial:  serial,
		Refresh: 28800,
		Retry:   7200,
		Expire:  604800,
		Minttl:  60,
	}
}

// txtStrings returns a TXT record's character-strings.
func txtStrings(record *config.Records) []string {
	if len(record.Strings) > 0 {
		return record.Strings
	}
	return []string{record.Address}
}

// wildcardFor returns the wildcard name for a given domain under a zone.
// e.g., "foo.bar.example.com." under zone "example.com" → "*.example.com.".
//
// Both sides are canonicalised before the suffix test, which is a byte
// comparison. Callers pass a canonical name and a canonical zone today, so this
// is belt and braces — but it is the kind of byte comparison that survives only
// as long as its two inputs happen to agree, which is how the case bug reached
// production in the first place.
func wildcardFor(name string, zone string) string {
	zoneFQDN := config.CanonicalFQDN(zone)
	if !strings.HasSuffix(config.CanonicalFQDN(name), zoneFQDN) {
		return ""
	}
	return "*." + zoneFQDN
}

// isUDP returns true if the response writer is using UDP transport.
func isUDP(w dns.ResponseWriter) bool {
	_, ok := w.RemoteAddr().(*net.UDPAddr)
	return ok
}

// writeResponse writes the DNS reply, logging any write error.
func writeResponse(w dns.ResponseWriter, msg *dns.Msg) {
	if err := w.WriteMsg(msg); err != nil {
		slog.Debug("failed to write DNS response", "error", err)
	}
}
