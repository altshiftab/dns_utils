package dns_utils

import (
	"context"
	"net"
	"slices"
	"testing"

	"github.com/miekg/dns"
)

// serveZone starts a UDP server that gives the same records in answer to every question.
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
		name        string
		rcode       int
		records     []dns.RR
		expected    []string
		expectError bool
	}{
		{name: "an unsigned zone"},
		{name: "every key is returned", records: []dns.RR{zoneKey, keySigningKey}, expected: []string{"AwEAAQ==", "AwEAAg=="}},
		{name: "other records are left out", records: []dns.RR{other, zoneKey}, expected: []string{"AwEAAQ=="}},
		{name: "nothing but other records", records: []dns.RR{other}},
		{name: "a failure is not an unsigned zone", rcode: dns.RcodeServerFailure, expectError: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			address := serveZone(t, testCase.rcode, testCase.records...)

			records, err := GetDnskeyRecords(context.Background(), "example.com", &dns.Client{}, address)
			if (err != nil) != testCase.expectError {
				t.Fatalf("GetDnskeyRecords() error = %v, want error %v", err, testCase.expectError)
			}

			var keys []string
			for _, record := range records {
				keys = append(keys, record.PublicKey)
			}
			if !slices.Equal(keys, testCase.expected) {
				t.Errorf("GetDnskeyRecords() = %v, want %v", keys, testCase.expected)
			}

			supported, err := SupportsDnssec(context.Background(), "example.com", &dns.Client{}, address)
			if (err != nil) != testCase.expectError {
				t.Fatalf("SupportsDnssec() error = %v, want error %v", err, testCase.expectError)
			}
			if expected := len(testCase.expected) != 0; supported != expected {
				t.Errorf("SupportsDnssec() = %v, want %v", supported, expected)
			}
		})
	}
}
