package dns_utils

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	dnsUtilsErrors "github.com/altshiftab/dns_utils/pkg/errors"
	"github.com/miekg/dns"
)

// silentFor starts a UDP server that ignores the first silences questions it gets, and answers the rest
// with rcode. It returns the server's address and the count of questions it has got.
func silentFor(t *testing.T, silences int64, rcode int) (string, *atomic.Int64) {
	t.Helper()

	packetConn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen packet: %v", err)
	}

	address := packetConn.LocalAddr()
	if address == nil {
		t.Fatal("the server has no address")
	}

	var questions atomic.Int64
	started := make(chan struct{})
	stopped := make(chan struct{})

	server := &dns.Server{
		PacketConn:        packetConn,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			if questions.Add(1) <= silences {
				return
			}

			response := new(dns.Msg)
			response.SetRcode(request, rcode)
			if rcode == dns.RcodeSuccess {
				response.Answer = []dns.RR{
					&dns.TXT{
						Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
						Txt: []string{"found"},
					},
				}
			}
			_ = writer.WriteMsg(response)
		}),
	}

	go func() {
		defer close(stopped)
		_ = server.ActivateAndServe()
	}()
	<-started
	t.Cleanup(func() {
		_ = server.Shutdown()
		<-stopped
	})

	return address.String(), &questions
}

func TestGetDnsAnswerStrings_Retry(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name              string
		silences          int64
		rcode             int
		expectedQuestions int64
		expectTimeout     bool
		expectedRcode     int
	}{
		{name: "an answer is not asked for twice", expectedQuestions: 1},
		{name: "a lost question is sent again", silences: 1, expectedQuestions: 2},
		{name: "a server that stays silent is given up on", silences: 10, expectedQuestions: 2, expectTimeout: true},
		{
			name:              "a failure is an answer",
			rcode:             dns.RcodeServerFailure,
			expectedQuestions: 1,
			expectedRcode:     dns.RcodeServerFailure,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			address, questions := silentFor(t, testCase.silences, testCase.rcode)
			client := &dns.Client{ReadTimeout: 300 * time.Millisecond}

			answers, err := GetDnsAnswerStrings(t.Context(), "example.com", dns.TypeTXT, client, address)

			switch {
			case testCase.expectTimeout:
				if netError, ok := errors.AsType[net.Error](err); !ok || !netError.Timeout() {
					t.Errorf("GetDnsAnswerStrings() = %v, want a timeout", err)
				}
			case testCase.expectedRcode != 0:
				rcodeError, ok := errors.AsType[*dnsUtilsErrors.RcodeError](err)
				if !ok || rcodeError == nil || rcodeError.Rcode != testCase.expectedRcode {
					t.Errorf("GetDnsAnswerStrings() = %v, want rcode %d", err, testCase.expectedRcode)
				}
			default:
				if err != nil {
					t.Fatalf("GetDnsAnswerStrings() = %v, want nil", err)
				}
				if len(answers) != 1 || answers[0] != "found" {
					t.Errorf("GetDnsAnswerStrings() = %q, want %q", answers, "found")
				}
			}

			if got := questions.Load(); got != testCase.expectedQuestions {
				t.Errorf("the server was asked %d times, want %d", got, testCase.expectedQuestions)
			}
		})
	}
}

// The caller's deadline bounds all attempts together, not each of them.
func TestGetDnsAnswerStrings_RetryHonoursContextDeadline(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name              string
		readTimeout       time.Duration
		deadline          time.Duration
		expectedQuestions int64
	}{
		{name: "within the first attempt", readTimeout: 2 * time.Second, deadline: 150 * time.Millisecond, expectedQuestions: 1},
		{name: "within the second attempt", readTimeout: time.Second, deadline: 1300 * time.Millisecond, expectedQuestions: 2},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			address, questions := silentFor(t, 10, dns.RcodeSuccess)

			ctx, cancel := context.WithTimeout(t.Context(), testCase.deadline)
			defer cancel()

			start := time.Now()
			_, err := GetDnsAnswerStrings(ctx, "example.com", dns.TypeTXT, &dns.Client{ReadTimeout: testCase.readTimeout}, address)
			elapsed := time.Since(start)

			if netError, ok := errors.AsType[net.Error](err); !ok || !netError.Timeout() {
				t.Errorf("GetDnsAnswerStrings() = %v, want a timeout", err)
			}
			if limit := testCase.deadline + 400*time.Millisecond; elapsed > limit {
				t.Errorf("the lookup took %v, so the caller's deadline was not honoured", elapsed)
			}
			if got := questions.Load(); got != testCase.expectedQuestions {
				t.Errorf("the server was asked %d times, want %d", got, testCase.expectedQuestions)
			}
		})
	}
}

// unawareContext is one that never learns that its deadline has passed, as for an instant when the
// socket's timer, set to the same time, is the first to fire.
type unawareContext struct {
	context.Context //nolint:containedctx // it stands in for one

	deadline time.Time
}

func (c unawareContext) Deadline() (time.Time, bool) { return c.deadline, true }

// The error is to be the one of the attempt that ran out of time, not of one begun after that.
func TestExchangeWithRetry_DeadlineBeforeContext(t *testing.T) {
	t.Parallel()

	address, questions := silentFor(t, 10, dns.RcodeSuccess)

	message := new(dns.Msg)
	message.SetQuestion("example.com.", dns.TypeTXT)

	ctx := unawareContext{Context: t.Context(), deadline: time.Now().Add(150 * time.Millisecond)}
	_, err := exchangeWithRetry(ctx, message, &dns.Client{}, address)

	if operation, ok := errors.AsType[*net.OpError](err); !ok || operation == nil || operation.Op != "read" {
		t.Errorf("exchangeWithRetry() = %v, want a timeout from reading", err)
	}
	if got := questions.Load(); got != 1 {
		t.Errorf("the server was asked %d times, want 1", got)
	}
}

func TestIsOver(t *testing.T) {
	t.Parallel()

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	ahead, cancelAhead := context.WithTimeout(t.Context(), time.Hour)
	t.Cleanup(cancelAhead)

	testCases := []struct {
		name     string
		ctx      context.Context //nolint:containedctx // what is tested
		expected bool
	}{
		{name: "no deadline", ctx: t.Context()},
		{name: "a deadline ahead", ctx: ahead},
		{name: "cancelled", ctx: cancelled, expected: true},
		{name: "past its deadline, and not aware of it", ctx: unawareContext{Context: t.Context()}, expected: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := isOver(testCase.ctx); got != testCase.expected {
				t.Errorf("isOver() = %v, want %v", got, testCase.expected)
			}
		})
	}
}

// Only a question lost over UDP is sent again: TCP makes up for loss by itself, and a port that turns the
// question away has answered.
func TestExchangeWithRetry_AsksOnce(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		network       string
		listens       bool
		expectTimeout bool
	}{
		{name: "silence over tcp", network: "tcp", listens: true, expectTimeout: true},
		{name: "a closed udp port", network: "udp"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var listener interface {
				Close() error
			}
			var address net.Addr

			if testCase.network == "tcp" {
				// Never accepted from, so what connects gets no answer.
				tcpListener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen: %v", err)
				}
				listener, address = tcpListener, tcpListener.Addr()
			} else {
				packetConn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen packet: %v", err)
				}
				listener, address = packetConn, packetConn.LocalAddr()
			}
			if testCase.listens {
				t.Cleanup(func() { _ = listener.Close() })
			} else if err := listener.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			var attempts atomic.Int64
			client := &dns.Client{
				Net:         testCase.network,
				ReadTimeout: 200 * time.Millisecond,
				Dialer: &net.Dialer{Control: func(string, string, syscall.RawConn) error {
					attempts.Add(1)
					return nil
				}},
			}

			message := new(dns.Msg)
			message.SetQuestion("example.com.", dns.TypeTXT)

			_, err := exchangeWithRetry(t.Context(), message, client, address.String())
			if netError, ok := errors.AsType[net.Error](err); !ok || netError.Timeout() != testCase.expectTimeout {
				t.Errorf("exchangeWithRetry() = %v, want a network error, a timeout: %v", err, testCase.expectTimeout)
			}
			if got := attempts.Load(); got != 1 {
				t.Errorf("%d attempts were made, want 1", got)
			}
		})
	}
}

// Signing a message with TSIG takes its TSIG record away, so one that is sent again has to be signed
// again, or the server answers a question it cannot tell is ours, and nothing vouches for the answer.
func TestGetDnsAnswersWithMessage_RetryKeepsTsig(t *testing.T) {
	t.Parallel()

	const keyName = "key.example.com."
	secrets := map[string]string{keyName: "c2VjcmV0IGZvciB0aGUgdGVzdA=="}

	testCases := []struct {
		name string
		// silent and truncated are how the first question is met.
		silent    bool
		truncated bool
	}{
		{name: "after silence", silent: true},
		{name: "over tcp, after a truncated answer", truncated: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var mutex sync.Mutex
			var signed []bool

			handler := dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
				tsig := request.IsTsig()

				mutex.Lock()
				signed = append(signed, tsig != nil && writer.TsigStatus() == nil)
				first := len(signed) == 1
				mutex.Unlock()

				if first && testCase.silent {
					return
				}

				response := new(dns.Msg)
				response.SetReply(request)
				response.Truncated = first && testCase.truncated
				if tsig != nil {
					response.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())
				}
				_ = writer.WriteMsg(response)
			})

			// The same port for both, as a resolver has.
			listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			address := listener.Addr().String()
			packetConn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", address)
			if err != nil {
				t.Fatalf("listen packet: %v", err)
			}

			for _, server := range []*dns.Server{
				{Listener: listener, Handler: handler, TsigSecret: secrets},
				{PacketConn: packetConn, Handler: handler, TsigSecret: secrets},
			} {
				started := make(chan struct{})
				server.NotifyStartedFunc = func() { close(started) }
				go func() { _ = server.ActivateAndServe() }()
				<-started
				t.Cleanup(func() { _ = server.Shutdown() })
			}

			message := new(dns.Msg)
			message.SetQuestion("example.com.", dns.TypeTXT)
			message.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())

			client := &dns.Client{ReadTimeout: 300 * time.Millisecond, TsigSecret: secrets}
			if _, err := GetDnsAnswersWithMessage(t.Context(), message, client, address); err != nil {
				t.Fatalf("GetDnsAnswersWithMessage() = %v, want nil", err)
			}

			mutex.Lock()
			defer mutex.Unlock()
			if !slices.Equal(signed, []bool{true, true}) {
				t.Errorf("the questions were signed: %v, want both", signed)
			}
			if message.IsTsig() == nil {
				t.Error("the caller's message lost its signature record")
			}
		})
	}
}
