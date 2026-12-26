package dns_utils

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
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

	address, questions := silentFor(t, 10, dns.RcodeSuccess)

	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	if _, err := GetDnsAnswerStrings(ctx, "example.com", dns.TypeTXT, &dns.Client{}, address); err == nil {
		t.Fatal("GetDnsAnswerStrings() = nil, want an error")
	}

	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("the lookup took %v, so the caller's deadline was not honoured", elapsed)
	}
	if got := questions.Load(); got > 1 {
		t.Errorf("the server was asked %d times after the caller's time was up, want 1", got)
	}
}
