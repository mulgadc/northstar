package backend_test

import (
	"net"
	"sync"
	"syscall"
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
		_, err := ask(t, u, "broken.example.")
		require.Error(t, err, "no forwarder resolves the name")
		assert.Equal(t, 0, backend.Fails(u, first.addr), "round %d: a SERVFAIL for one name cooled the forwarder", i)

		before := backup.queries.Load()
		requireAnswer(t, u, "good.example.")
		assert.Equal(t, before, backup.queries.Load(), "round %d: the next name went to the backup first", i)
		clk.advance(time.Second)
	}

	assert.Equal(t, 0, logs.count("upstream DNS server failing"))
	assert.Equal(t, 0, logs.count("upstream DNS server recovered"))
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

// The guest path: a name no forwarder can resolve gets SERVFAIL through the
// handler, and neither forwarder is cooled for it.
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

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestAmbiguous_SocketTimeoutIsHeldLikeAnExpiredAttempt(t *testing.T) {
	sock := &net.OpError{Op: "read", Net: "udp", Err: timeoutError{}}
	assert.True(t, backend.Ambiguous(nil, sock, false), "a socket deadline counted at once")
	refusedConn := &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}
	assert.False(t, backend.Ambiguous(nil, refusedConn, false), "a refused connection is the forwarder's fault")
	servfail := new(dns.Msg)
	servfail.Rcode = dns.RcodeServerFailure
	assert.True(t, backend.Ambiguous(servfail, nil, false))
	notimp := new(dns.Msg)
	notimp.Rcode = dns.RcodeNotImplemented
	assert.False(t, backend.Ambiguous(notimp, nil, false))
}

// waitFor fails the test if ch does not deliver within a bound, so a
// regression fails rather than hangs the suite.
func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// releaser closes a hold channel once, from the test or its cleanup.
func releaser(t *testing.T) (chan struct{}, func()) {
	ch := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(ch) }) }
	t.Cleanup(release)
	return ch, release
}

// The trial forwarder answers SERVFAIL for a.example. and holds b.example.;
// the backup holds a.example. and answers everything else.
func trialFixture(t *testing.T, onB func(w dns.ResponseWriter, r *dns.Msg)) (*backend.Upstream, *fake, *fake, func()) {
	t.Helper()
	releaseA, freeA := releaser(t)
	first := startFake(t, func(w dns.ResponseWriter, r *dns.Msg) {
		if r.Question[0].Name == "a.example." {
			answerRcode(dns.RcodeServerFailure)(w, r)
			return
		}
		onB(w, r)
	})
	backup := startFake(t, byName("a.example.", hold(releaseA)))
	u, clk := newUpstream(t, first, backup)
	backend.SetHealth(u, first.addr, 1, clk.now().Add(-time.Second))
	return u, first, backup, freeA
}

// A SERVFAIL on a trial releases the trial at once; when the backup later
// answers, the held failure must not clear a trial another lookup took.
func TestExchange_HeldFailureKeepsAnotherLookupsTrial(t *testing.T) {
	releaseB, freeB := releaser(t)
	u, first, backup, freeA := trialFixture(t, hold(releaseB))

	doneA, doneB := make(chan error, 1), make(chan error, 1)
	go func() { _, err := ask(t, u, "a.example."); doneA <- err }()
	waitFor(t, first.received, "query A at the trial forwarder")
	waitFor(t, backup.received, "query A at the backup")
	go func() { _, err := ask(t, u, "b.example."); doneB <- err }()
	waitFor(t, first.received, "query B at the released trial forwarder")
	require.True(t, backend.Trial(u, first.addr), "the second lookup did not take the trial")

	freeA()
	require.NoError(t, waitFor(t, doneA, "query A"))
	assert.True(t, backend.Trial(u, first.addr), "the held failure cleared the other lookup's trial")
	assert.Equal(t, 2, backend.Fails(u, first.addr), "the backup's answer did not count the held SERVFAIL")

	freeB()
	require.NoError(t, waitFor(t, doneB, "query B"))
}

// A held failure is dropped when the forwarder has answered another lookup
// since: a newer recovery wins over an older failure.
func TestExchange_HeldFailureDoesNotUndoANewerRecovery(t *testing.T) {
	u, first, backup, freeA := trialFixture(t, answerA)

	doneA := make(chan error, 1)
	go func() { _, err := ask(t, u, "a.example."); doneA <- err }()
	waitFor(t, first.received, "query A at the trial forwarder")
	waitFor(t, backup.received, "query A at the backup")
	requireAnswer(t, u, "b.example.")
	require.Equal(t, 0, backend.Fails(u, first.addr), "query B's answer did not recover the forwarder")

	freeA()
	require.NoError(t, waitFor(t, doneA, "query A"))
	assert.Equal(t, 0, backend.Fails(u, first.addr), "an older held failure cooled a recovered forwarder")
}

// A recursive resolver's policy REFUSED says nothing about whether the name
// resolves, so it does not count a held SERVFAIL.
func TestExchange_PolicyRefusalDoesNotCountAHeldFailure(t *testing.T) {
	first := startFake(t, answerRcode(dns.RcodeServerFailure))
	backup := startFake(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		m.RecursionAvailable = true
		_ = w.WriteMsg(m)
	})
	u, _ := newUpstream(t, first, backup)

	resp, err := ask(t, u, "blocked.example.")
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeRefused, resp.Rcode)
	assert.Equal(t, 0, backend.Fails(u, first.addr))
}

// A DoT forwarder that accepts TCP and never completes the handshake fails
// before the query is sent: that is the forwarder's fault, whatever the name.
func TestExchange_DialTimeoutCountsAtOnce(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	backup := startFake(t, answerRcode(dns.RcodeServerFailure))
	u := backend.NewUpstream(backend.ParseUpstreamServers([]string{"tls://" + ln.Addr().String(), backup.addr}))

	_, err = ask(t, u, "any.example.")
	require.Error(t, err)
	assert.Equal(t, 1, backend.Fails(u, ln.Addr().String()), "a handshake that never finished was held as the name's fault")
	assert.Equal(t, 0, backend.Fails(u, backup.addr))
}
