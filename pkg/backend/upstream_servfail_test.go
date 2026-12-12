package backend_test

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mulgadc/northstar/pkg/backend"
	"github.com/mulgadc/northstar/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// byName answers one name with special and every other name with answerA, as a
// healthy recursive resolver does when one domain's own servers are broken.
func byName(name string, special func(w dns.ResponseWriter, r *dns.Msg)) func(w dns.ResponseWriter, r *dns.Msg) {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		if r.Question[0].Name == name {
			special(w, r)
			return
		}
		answerA(w, r)
	}
}

func TestExchange_ServfailForOneNameKeepsTheForwarderInFront(t *testing.T) {
	logs := captureLogs(t)
	servfail := answerRcode(dns.RcodeServerFailure)
	first := startFake(t, byName("broken.example.", servfail))
	backup := startFake(t, byName("broken.example.", servfail))
	u, clk := newUpstream(t, first, backup)

	for i := range 10 {
		resp, err := ask(t, u, "broken.example.")
		require.NoError(t, err, "a relayed SERVFAIL is an answer")
		assert.Equal(t, dns.RcodeServerFailure, resp.Rcode)
		assert.Equal(t, 0, backend.Fails(u, first.addr), "round %d: a SERVFAIL for one name cooled the forwarder", i)

		before := backup.queries.Load()
		requireAnswer(t, u, "good.example.")
		assert.Equal(t, before, backup.queries.Load(), "round %d: the next name went to the backup first", i)
		clk.advance(time.Second)
	}

	assert.Equal(t, 0, logs.count("upstream DNS server failing"))
	assert.Equal(t, 0, logs.count("upstream DNS server recovered"))
	assert.Equal(t, 0, logs.count("all upstream DNS servers failed"))
}

func TestExchange_SlowNameDoesNotCoolTheForwarders(t *testing.T) {
	logs := captureLogs(t)
	first := startFake(t, byName("slow.example.", never))
	backup := startFake(t, byName("slow.example.", never))
	u, _ := newUpstream(t, first, backup)

	// No forwarder answers within the query budget: the name is slow, and
	// neither forwarder has shown it is the one at fault.
	_, err := ask(t, u, "slow.example.")
	require.Error(t, err)
	assert.Equal(t, 0, backend.Fails(u, first.addr), "a slow name cooled the first forwarder")
	assert.Equal(t, 0, backend.Fails(u, backup.addr), "a slow name cooled the backup")

	before := backup.queries.Load()
	requireAnswer(t, u, "after.example.")
	assert.Equal(t, before, backup.queries.Load(), "the next name went to the backup first")
	assert.Equal(t, 0, logs.count("upstream DNS server failing"))
}

// The guest path: a name no forwarder can resolve gets the forwarder's
// SERVFAIL through the handler, and neither forwarder is cooled for it.
func TestServeDNS_ServfailNameDoesNotReorderForwarders(t *testing.T) {
	servfail := answerRcode(dns.RcodeServerFailure)
	first := startFake(t, byName("broken.example.", servfail))
	backup := startFake(t, byName("broken.example.", servfail))
	u, _ := newUpstream(t, first, backup)
	cfg := &config.Config{
		Records: make(map[config.DomainLookup][]config.Records),
		Domain:  make(map[string]config.Domain),
	}
	h := backend.NewHandler(cfg, u, backend.NewRecursionPolicy(false, nil))

	serve := func(name string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		w := &fakeResponseWriter{}
		h.ServeDNS(w, m)
		require.NotNil(t, w.msg)
		return w.msg
	}

	broken := serve("broken.example.")
	assert.Equal(t, dns.RcodeServerFailure, broken.Rcode)
	assert.Equal(t, 0, backend.Fails(u, first.addr))
	assert.Equal(t, 0, backend.Fails(u, backup.addr))
	before := backup.queries.Load()
	resp := serve("good.example.")
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.Equal(t, before, backup.queries.Load(), "the guest's next name went to the backup first")
}
