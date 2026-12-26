package dns_utils

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"

	dnsUtilsErrors "github.com/altshiftab/dns_utils/pkg/errors"
	"github.com/miekg/dns"
)

// asksForKeys reports whether the request is one a strict server answers with the zone's keys and their
// signatures: for the DNSKEY records of example.com, with DNSSEC asked for and no malformed cookie.
func asksForKeys(request *dns.Msg) bool {
	if len(request.Question) != 1 {
		return false
	}
	if question := request.Question[0]; question.Name != "example.com." || question.Qtype != dns.TypeDNSKEY {
		return false
	}

	opt := request.IsEdns0()
	if opt == nil || !opt.Do() {
		return false
	}

	// A client cookie is 8 bytes, here in hexadecimal; RFC 7873 has FORMERR for one that is shorter.
	return !slices.ContainsFunc(opt.Option, func(option dns.EDNS0) bool {
		cookie, ok := option.(*dns.EDNS0_COOKIE)
		return ok && len(cookie.Cookie) < 16
	})
}

// serveZone starts a UDP server that answers a question for the zone's keys with the records, and any
// other with FORMERR.
func serveZone(t *testing.T, rcode int, records ...dns.RR) string {
	t.Helper()

	packetConn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen packet: %v", err)
	}

	address := packetConn.LocalAddr()
	if address == nil {
		t.Fatal("the server has no address")
	}

	started := make(chan struct{})
	stopped := make(chan struct{})

	server := &dns.Server{
		PacketConn:        packetConn,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			if !asksForKeys(request) {
				response.SetRcode(request, dns.RcodeFormatError)
				_ = writer.WriteMsg(response)

				return
			}

			response.SetRcode(request, rcode)
			response.Answer = records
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

	return address.String()
}

// rcodeOf returns the rcode the error reports, or success for no error.
func rcodeOf(t *testing.T, err error) int {
	t.Helper()

	if err == nil {
		return dns.RcodeSuccess
	}

	rcodeError, ok := errors.AsType[*dnsUtilsErrors.RcodeError](err)
	if !ok || rcodeError == nil {
		t.Fatalf("error = %v, want one with an rcode", err)
	}

	return rcodeError.Rcode
}

func TestGetDnskeyRecords(t *testing.T) {
	t.Parallel()

	header := func(recordType uint16) dns.RR_Header {
		return dns.RR_Header{Name: "example.com.", Rrtype: recordType, Class: dns.ClassINET, Ttl: 60}
	}
	zoneKey := &dns.DNSKEY{
		Hdr: header(dns.TypeDNSKEY), Flags: 256, Protocol: 3, Algorithm: dns.RSASHA256, PublicKey: "AwEAAQ==",
	}
	keySigningKey := &dns.DNSKEY{
		Hdr: header(dns.TypeDNSKEY), Flags: 257, Protocol: 3, Algorithm: dns.RSASHA256, PublicKey: "AwEAAg==",
	}
	other := &dns.TXT{Hdr: header(dns.TypeTXT), Txt: []string{"not a key"}}

	testCases := []struct {
		name          string
		rcode         int
		records       []dns.RR
		expected      []string
		expectedRcode int
	}{
		{name: "an unsigned zone"},
		{name: "every key is returned", records: []dns.RR{zoneKey, keySigningKey}, expected: []string{"AwEAAQ==", "AwEAAg=="}},
		{name: "other records are left out", records: []dns.RR{other, zoneKey}, expected: []string{"AwEAAQ=="}},
		{name: "nothing but other records", records: []dns.RR{other}},
		{name: "a failure is not an unsigned zone", rcode: dns.RcodeServerFailure, expectedRcode: dns.RcodeServerFailure},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			address := serveZone(t, testCase.rcode, testCase.records...)

			records, err := GetDnskeyRecords(context.Background(), "example.com", &dns.Client{}, address)
			if got := rcodeOf(t, err); got != testCase.expectedRcode {
				t.Fatalf("GetDnskeyRecords() error = %v, want rcode %d", err, testCase.expectedRcode)
			}

			var keys []string
			for _, record := range records {
				keys = append(keys, record.PublicKey)
			}
			if !slices.Equal(keys, testCase.expected) {
				t.Errorf("GetDnskeyRecords() = %v, want %v", keys, testCase.expected)
			}

			supported, err := SupportsDnssec(context.Background(), "example.com", &dns.Client{}, address)
			if got := rcodeOf(t, err); got != testCase.expectedRcode {
				t.Fatalf("SupportsDnssec() error = %v, want rcode %d", err, testCase.expectedRcode)
			}
			if expected := len(testCase.expected) != 0; supported != expected {
				t.Errorf("SupportsDnssec() = %v, want %v", supported, expected)
			}
		})
	}
}
