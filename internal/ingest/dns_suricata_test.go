package ingest

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestDNSAndSuricataFormatRegistration(t *testing.T) {
	for _, raw := range []string{"dns", "dns-jsonl", "adguard", "coredns", "systemd-resolved", " Coredns "} {
		got, err := ParseFormat(raw)
		if err != nil || got != FormatDNS {
			t.Fatalf("ParseFormat(%q) = %q, %v; want %q", raw, got, err, FormatDNS)
		}
	}
	for _, raw := range []string{"suricata", "suricata-eve", "eve", " EVE "} {
		got, err := ParseFormat(raw)
		if err != nil || got != FormatSuricata {
			t.Fatalf("ParseFormat(%q) = %q, %v; want %q", raw, got, err, FormatSuricata)
		}
	}
	for _, raw := range []string{"alderson", "openhack", "open-hack"} {
		if _, err := ParseFormat(raw); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("ParseFormat(%q) err = %v, want ErrUnsupportedFormat", raw, err)
		}
	}

	adguard := `{"T":"2025-12-02T14:22:31.123456Z","QH":"cfg.turbo-gateway.com","QT":"A","QC":"IN","CP":"","IP":"10.0.1.15","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":14250000,"Result":{}}`
	res, err := Parse(FormatDNS, strings.NewReader(adguard), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("dns default source res=%+v err=%v", res, err)
	}
	if res.Events[0].Source != "dns" || res.Events[0].Category != "dns" {
		t.Fatalf("dns default attribution source=%q category=%q", res.Events[0].Source, res.Events[0].Category)
	}

	alert := `{"timestamp":"2025-12-02T14:22:31.123456+0000","event_type":"alert","flow_id":1923374056181492,"src_ip":"10.0.1.15","alert":{"signature_id":1,"severity":2}}`
	res, err = Parse(FormatSuricata, strings.NewReader(alert), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("suricata default source res=%+v err=%v", res, err)
	}
	if res.Events[0].Source != "suricata" || res.Events[0].Category != "suricata_alert" {
		t.Fatalf("suricata attribution source=%q category=%q", res.Events[0].Source, res.Events[0].Category)
	}
}

func TestComputeDNSFeaturesDeterministicAndBounds(t *testing.T) {
	cases := []struct {
		raw  string
		want DNSFeatures
	}{
		{
			raw: "\x00  CFG.Turbo-Gateway.COM...\x01 ",
			want: DNSFeatures{
				QName: "cfg.turbo-gateway.com", TLD: "com", LabelCount: 3, MaxLabelLen: 13,
				TotalLen: 21, DigitRatioPct: 0, ConsonantRatioPct: 57, LooksBase32OrHex: false,
			},
		},
		{
			raw: "pub-a9f8c7d6e5b4a3c2.r2.dev",
			want: DNSFeatures{
				QName: "pub-a9f8c7d6e5b4a3c2.r2.dev", TLD: "dev", LabelCount: 3, MaxLabelLen: 20,
				TotalLen: 27, DigitRatioPct: 33, ConsonantRatioPct: 37, LooksBase32OrHex: false,
			},
		},
		{
			raw: "api.github.com",
			want: DNSFeatures{
				QName: "api.github.com", TLD: "com", LabelCount: 3, MaxLabelLen: 6,
				TotalLen: 14, DigitRatioPct: 0, ConsonantRatioPct: 50, LooksBase32OrHex: false,
			},
		},
		{
			raw: "deadbeefcafe1234.r2.dev",
			want: DNSFeatures{
				QName: "deadbeefcafe1234.r2.dev", TLD: "dev", LabelCount: 3, MaxLabelLen: 16,
				TotalLen: 23, DigitRatioPct: 22, ConsonantRatioPct: 39, LooksBase32OrHex: true,
			},
		},
		{
			raw: "mfrggzdfmztwq2lk.example.com",
			want: DNSFeatures{
				QName: "mfrggzdfmztwq2lk.example.com", TLD: "com", LabelCount: 3, MaxLabelLen: 16,
				TotalLen: 28, DigitRatioPct: 4, ConsonantRatioPct: 75, LooksBase32OrHex: true,
			},
		},
		{
			raw: "xqzvtbknmwrphglfdq.com",
			want: DNSFeatures{
				QName: "xqzvtbknmwrphglfdq.com", TLD: "com", LabelCount: 2, MaxLabelLen: 18,
				TotalLen: 22, DigitRatioPct: 0, ConsonantRatioPct: 91, LooksBase32OrHex: false,
			},
		},
	}
	for _, tc := range cases {
		got, err := ComputeDNSFeatures(tc.raw)
		if err != nil {
			t.Fatalf("ComputeDNSFeatures(%q) err = %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ComputeDNSFeatures(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}

	for _, tc := range []struct {
		raw  string
		want error
	}{
		{"", errEmptyDNSQName},
		{"   ", errEmptyDNSQName},
		{"...", errEmptyDNSQName},
		{strings.Repeat("a", 254), errDNSQNameTooLong},
		{strings.Repeat("a", 64) + ".example.com", errDNSLabelTooLong},
		{"a..b", errDNSEmptyLabel},
		{".a", errDNSEmptyLabel},
	} {
		if _, err := ComputeDNSFeatures(tc.raw); !errors.Is(err, tc.want) {
			t.Fatalf("ComputeDNSFeatures(%q) err = %v, want %v", tc.raw, err, tc.want)
		}
	}

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"deadbeef.com", false},
		{"deadbeefcafe1234", true},
		{"a.deadbeefcafe1234", false},
		{"012345678901.example.com", false},
		{"0123456789ab.example.com", true},
		{"deadbeefcafe1234.example.com", true},
		{"mfrggzdfmztwq2lk.example.com", true},
		{"mfrggzdfmztwq2lk.com", true},
		{"abcdefghijklmno.example.com", false},
	} {
		got, err := ComputeDNSFeatures(tc.raw)
		if err != nil {
			t.Fatalf("ComputeDNSFeatures(%q) err = %v", tc.raw, err)
		}
		if got.LooksBase32OrHex != tc.want {
			t.Fatalf("ComputeDNSFeatures(%q).LooksBase32OrHex = %v, want %v", tc.raw, got.LooksBase32OrHex, tc.want)
		}
	}

	dga, err := ComputeDNSFeatures("xqzvtbknmwrphglfdq.com")
	if err != nil {
		t.Fatal(err)
	}
	benign, err := ComputeDNSFeatures("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if !(dga.MaxLabelLen >= 16 && dga.ConsonantRatioPct >= 75) {
		t.Fatalf("dga features = %+v", dga)
	}
	if benign.MaxLabelLen >= 16 || benign.ConsonantRatioPct >= 75 {
		t.Fatalf("benign features = %+v", benign)
	}
}

func TestAdGuardHomeQueryLogFixtures(t *testing.T) {
	input := strings.Join([]string{
		`{"T":"2025-12-02T14:22:31.123456Z","QH":"cfg.turbo-gateway.com","QT":"A","QC":"IN","CP":"","IP":"10.0.1.15","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":14250000,"Result":{}}`,
		`{"T":"2025-12-02T14:22:32.000000Z","QH":"pub-a9f8c7d6e5b4a3c2.r2.dev","QT":"A","QC":"IN","CP":"doh","IP":"10.0.1.16","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":5100000,"Cached":true,"Result":{"IsFiltered":true,"Reason":3},"CID":"cid-1"}`,
		`{"T":"2025-12-02T14:22:33.000000Z","QH":"api.github.com","QT":"AAAA","QC":"IN","CP":"udp","IP":"10.0.1.15","Upstream":"https://dns.quad9.net:443/dns-query","Elapsed":3000000,"Result":{},"Status":"NOERROR"}`,
	}, "\n") + "\n"
	res, err := Parse(FormatDNS, strings.NewReader(input), defaultOpts())
	if err != nil || len(res.Events) != 3 || res.ParseErrors != 0 {
		t.Fatalf("adguard res=%+v err=%v", res, err)
	}

	ev := res.Events[0]
	wantTS := time.Date(2025, 12, 2, 14, 22, 31, 123456000, time.UTC)
	if !ev.Timestamp.Equal(wantTS) {
		t.Fatalf("adguard timestamp = %v, want %v", ev.Timestamp, wantTS)
	}
	if ev.SrcIP != "10.0.1.15" || ev.Severity != models.SeverityInfo {
		t.Fatalf("adguard event = %+v", ev)
	}
	for key, want := range map[string]string{
		"dns_qname": "cfg.turbo-gateway.com", "dns_tld": "com", "dns_label_count": "3",
		"dns_max_label_len": "13", "dns_total_len": "21", "dns_digit_ratio_pct": "0",
		"dns_consonant_ratio_pct": "57", "dns_looks_base32_or_hex": "false",
		"dns_qtype": "A", "dns_qclass": "IN", "dns_client_ip": "10.0.1.15",
		"dns_upstream":   "https://dns.quad9.net:443/dns-query",
		"dns_elapsed_ns": "14250000", "dns_elapsed_ms": "14.25", "dns_filtered": "false",
	} {
		if got := ev.Fields[key]; got != want {
			t.Fatalf("adguard field %s = %q, want %q (fields=%+v)", key, got, want, ev.Fields)
		}
	}
	for _, key := range []string{"dns_cached", "dns_client_proto", "dns_filter_reason", "dns_rcode"} {
		if _, exists := ev.Fields[key]; exists {
			t.Fatalf("adguard unfiltered field %s should be absent: %+v", key, ev.Fields)
		}
	}

	filtered := res.Events[1]
	for key, want := range map[string]string{
		"dns_cached": "true", "dns_filtered": "true", "dns_filter_reason": "3",
		"dns_client_proto": "doh", "dns_client_id": "cid-1",
		"dns_tld": "dev", "dns_max_label_len": "20", "dns_digit_ratio_pct": "33",
		"dns_consonant_ratio_pct": "37", "dns_looks_base32_or_hex": "false",
		"dns_elapsed_ns": "5100000",
	} {
		if got := filtered.Fields[key]; got != want {
			t.Fatalf("adguard filtered field %s = %q, want %q", key, got, want)
		}
	}
	if _, exists := filtered.Fields["dns_rcode"]; exists {
		t.Fatalf("adguard Result.Reason leaked into dns_rcode: %+v", filtered.Fields)
	}

	statusEntry := res.Events[2]
	if statusEntry.Fields["dns_rcode"] != "NOERROR" || statusEntry.Fields["dns_qtype"] != "AAAA" {
		t.Fatalf("adguard optional Status mapping = %+v", statusEntry.Fields)
	}
	if statusEntry.Fields["dns_consonant_ratio_pct"] != "50" {
		t.Fatalf("api.github.com consonant ratio = %q", statusEntry.Fields["dns_consonant_ratio_pct"])
	}
}

func TestCoreDNSLogPluginFixtures(t *testing.T) {
	input := strings.Join([]string{
		`[INFO] {"remote":"10.0.1.15","proto":"udp","name":"cfg.turbo-gateway.com.","type":"A","class":"IN","rcode":"NOERROR","size":62,"rsize":118,"duration":"0.001234s"}`,
		`[WARNING] {"remote":"10.0.1.18","proto":"udp","name":"api.github.com.","type":"A","class":"IN","rcode":"NOERROR","size":55,"rsize":91,"duration":"0.000500s"}`,
		`[ERROR] {"remote":"10.0.1.19","proto":"udp","name":"api.github.com.","type":"A","class":"IN","rcode":"SERVFAIL","size":55,"rsize":75,"duration":"0.000500s"}`,
		`{"time":"2025-12-02T14:22:31.123456Z","remote":"10.0.1.15:52144","proto":"udp","name":"api.github.com.","type":"A","class":"IN","rcode":"NOERROR","size":55,"rsize":91,"duration":"0.000500s"}`,
		`{"ts":"2025-12-02T14:22:31Z","client_ip":"10.0.1.16:5353","qname":"pub-a9f8c7d6e5b4a3c2.r2.dev","qtype":"A","class":"IN","rcode":"NXDOMAIN","proto":"tcp","size":44,"rsize":88}`,
		`{"__REALTIME_TIMESTAMP":"1764685351123456","_HOSTNAME":"dns-node","SYSLOG_IDENTIFIER":"coredns","MESSAGE":"[INFO] {\"remote\":\"10.0.1.17:40000\",\"proto\":\"udp\",\"name\":\"api.github.com.\",\"type\":\"A\",\"class\":\"IN\",\"rcode\":\"NOERROR\",\"size\":55,\"rsize\":91,\"duration\":\"0.0001s\"}"}`,
		`{"remote":"[2001:db8::1]","proto":"udp","name":"api.github.com.","type":"AAAA","class":"IN","rcode":"NOERROR","size":48,"rsize":112,"duration":"0.000200s"}`,
	}, "\n") + "\n"
	opts := defaultOpts()
	res, err := Parse(FormatDNS, strings.NewReader(input), opts)
	if err != nil || len(res.Events) != 7 || res.ParseErrors != 0 {
		t.Fatalf("coredns res=%+v err=%v", res, err)
	}

	raw := res.Events[0]
	if !raw.Timestamp.Equal(opts.Now) {
		t.Fatalf("raw coredns timestamp = %v, want %v", raw.Timestamp, opts.Now)
	}
	if raw.SrcIP != "10.0.1.15" || raw.Source != "dns" || raw.Category != "dns" {
		t.Fatalf("raw coredns event = %+v", raw)
	}
	for key, want := range map[string]string{
		"dns_qname": "cfg.turbo-gateway.com", "dns_tld": "com", "dns_qtype": "A",
		"dns_qclass": "IN", "dns_rcode": "NOERROR", "dns_client_proto": "udp",
		"dns_client_ip": "10.0.1.15", "dns_request_size": "62", "dns_response_size": "118",
		"dns_duration": "0.001234s",
	} {
		if got := raw.Fields[key]; got != want {
			t.Fatalf("raw coredns field %s = %q, want %q", key, got, want)
		}
	}
	if res.Events[2].Fields["dns_rcode"] != "SERVFAIL" {
		t.Fatalf("error coredns rcode = %+v", res.Events[2].Fields)
	}

	shipper := res.Events[3]
	if shipper.SrcIP != "10.0.1.15" || shipper.Fields["dns_client_ip"] != "10.0.1.15" {
		t.Fatalf("shipper port stripping failed: src=%q fields=%+v", shipper.SrcIP, shipper.Fields)
	}
	wantTS := time.Date(2025, 12, 2, 14, 22, 31, 123456000, time.UTC)
	if !shipper.Timestamp.Equal(wantTS) {
		t.Fatalf("shipper timestamp = %v, want %v", shipper.Timestamp, wantTS)
	}
	if shipper.Fields["dns_qname"] != "api.github.com" || shipper.Fields["dns_consonant_ratio_pct"] != "50" {
		t.Fatalf("shipper fields = %+v", shipper.Fields)
	}

	qnameShipper := res.Events[4]
	if qnameShipper.SrcIP != "10.0.1.16" || qnameShipper.Fields["dns_qname"] != "pub-a9f8c7d6e5b4a3c2.r2.dev" {
		t.Fatalf("qname shipper event = %+v", qnameShipper)
	}
	if qnameShipper.Fields["dns_qtype"] != "A" || qnameShipper.Fields["dns_rcode"] != "NXDOMAIN" || qnameShipper.Fields["dns_client_proto"] != "tcp" {
		t.Fatalf("qname shipper fields = %+v", qnameShipper.Fields)
	}
	if !qnameShipper.Timestamp.Equal(time.Date(2025, 12, 2, 14, 22, 31, 0, time.UTC)) {
		t.Fatalf("qname shipper timestamp = %v", qnameShipper.Timestamp)
	}

	journal := res.Events[5]
	if journal.SrcIP != "10.0.1.17" || journal.Hostname != "dns-node" || journal.Process != "coredns" {
		t.Fatalf("journal wrapped coredns event = %+v", journal)
	}
	if !journal.Timestamp.Equal(time.UnixMicro(1764685351123456).UTC()) {
		t.Fatalf("journal wrapped timestamp = %v", journal.Timestamp)
	}
	if journal.Fields["dns_qname"] != "api.github.com" || journal.Fields["dns_rcode"] != "NOERROR" {
		t.Fatalf("journal wrapped fields = %+v", journal.Fields)
	}

	ipv6 := res.Events[6]
	if ipv6.SrcIP != "2001:db8::1" || ipv6.Fields["dns_client_ip"] != "2001:db8::1" {
		t.Fatalf("bracketed ipv6 remote normalization: src=%q fields=%+v", ipv6.SrcIP, ipv6.Fields)
	}
	if ipv6.Fields["dns_request_size"] != "48" || ipv6.Fields["dns_response_size"] != "112" {
		t.Fatalf("ipv6 request/response size fields = %+v", ipv6.Fields)
	}
}

func TestStripHostPortBracketedIPv6(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"[2001:db8::1]", "2001:db8::1"},
		{"[::1]", "::1"},
		{"[2001:db8::1]:5353", "2001:db8::1"},
		{"10.0.1.15:52144", "10.0.1.15"},
		{"2001:db8::1", "2001:db8::1"},
		{"", ""},
	} {
		if got := stripHostPort(tc.raw); got != tc.want {
			t.Fatalf("stripHostPort(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestSystemdResolvedJournalFixtures(t *testing.T) {
	lines := []string{
		`{"__REALTIME_TIMESTAMP":"1764685351123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","_SYSTEMD_UNIT":"systemd-resolved.service","MESSAGE":"Regular transaction 16320 for <cfg.turbo-gateway.com IN A> on scope dns on enp3s0/* now complete with <success> from network (unsigned; non-confidential)."}`,
		`{"__REALTIME_TIMESTAMP":"1764685352123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Regular transaction 16321 for <nonexistent.r2.dev IN A> on scope dns on enp3s0/* now complete with <rcode-failure> from network (unsigned; non-confidential)."}`,
		`{"__REALTIME_TIMESTAMP":"1764685353123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Looking up RR for pub-a9f8c7d6e5b4a3c2.r2.dev IN A."}`,
		`{"__REALTIME_TIMESTAMP":"1764685354123456","_HOSTNAME":"dns01","_PID":"412","SYSLOG_IDENTIFIER":"systemd-resolved","MESSAGE":"Flushed 12 resolver caches."}`,
	}
	res, err := Parse(FormatDNS, strings.NewReader(strings.Join(lines, "\n")+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 3 || res.ParseErrors != 0 {
		t.Fatalf("systemd res=%+v err=%v", res, err)
	}

	ev := res.Events[0]
	if !ev.Timestamp.Equal(time.UnixMicro(1764685351123456).UTC()) {
		t.Fatalf("systemd timestamp = %v", ev.Timestamp)
	}
	if ev.Hostname != "dns01" || ev.Process != "systemd-resolved" || ev.Source != "dns" || ev.Category != "dns" {
		t.Fatalf("systemd event = %+v", ev)
	}
	for key, want := range map[string]string{
		"proc_id": "412", "syslog_identifier": "systemd-resolved", "systemd_unit": "systemd-resolved.service",
		"dns_transaction_id": "16320", "dns_transaction_state": "success",
		"dns_qname": "cfg.turbo-gateway.com", "dns_tld": "com", "dns_qclass": "IN", "dns_qtype": "A",
		"dns_label_count": "3", "dns_max_label_len": "13", "dns_total_len": "21",
	} {
		if got := ev.Fields[key]; got != want {
			t.Fatalf("systemd field %s = %q, want %q", key, got, want)
		}
	}
	if _, exists := ev.Fields["dns_rcode"]; exists {
		t.Fatalf("systemd success transaction leaked into dns_rcode: %+v", ev.Fields)
	}

	failed := res.Events[1]
	if failed.Fields["dns_transaction_id"] != "16321" || failed.Fields["dns_transaction_state"] != "rcode-failure" {
		t.Fatalf("systemd failed transaction fields = %+v", failed.Fields)
	}
	if _, exists := failed.Fields["dns_rcode"]; exists {
		t.Fatalf("systemd transaction state conflated with dns_rcode: %+v", failed.Fields)
	}
	if failed.Fields["dns_qname"] != "nonexistent.r2.dev" || failed.Fields["dns_tld"] != "dev" {
		t.Fatalf("systemd failed qname fields = %+v", failed.Fields)
	}

	lookup := res.Events[2]
	if lookup.Fields["dns_qname"] != "pub-a9f8c7d6e5b4a3c2.r2.dev" || lookup.Fields["dns_qtype"] != "A" || lookup.Fields["dns_qclass"] != "IN" {
		t.Fatalf("systemd lookup fields = %+v", lookup.Fields)
	}
	if lookup.Fields["dns_max_label_len"] != "20" || lookup.Fields["dns_digit_ratio_pct"] != "33" || lookup.Fields["dns_consonant_ratio_pct"] != "37" {
		t.Fatalf("systemd lookup features = %+v", lookup.Fields)
	}
	for _, key := range []string{"dns_transaction_id", "dns_transaction_state", "dns_rcode"} {
		if _, exists := lookup.Fields[key]; exists {
			t.Fatalf("systemd lookup unexpected field %s: %+v", key, lookup.Fields)
		}
	}
}

func TestDNSLineBoundsInvalidQNamesAndLongValues(t *testing.T) {
	tooLongQName := strings.Repeat("a", 254)
	tooLongLabel := strings.Repeat("b", 64) + ".example.com"
	input := strings.Join([]string{
		`{"T":"2025-12-02T14:22:31Z","QH":"` + tooLongQName + `","QT":"A","Result":{}}`,
		`{"T":"2025-12-02T14:22:31Z","QH":"` + tooLongLabel + `","QT":"A","Result":{}}`,
		`{"T":"2025-12-02T14:22:31Z","QH":"api.github.com","QT":"A","QC":"IN","IP":"10.0.1.15","Result":{}}`,
		`{"T":"2025-12-02T14:22:31Z","QH":"cfg.turbo-gateway.com","QT":"A","QC":"IN","IP":"10.0.1.15","Upstream":"` + strings.Repeat("u", 600) + `","Result":{}}`,
	}, "\n") + "\n"
	res, err := Parse(FormatDNS, strings.NewReader(input), defaultOpts())
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 2 {
		t.Fatalf("dns bounds parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
	if res.Events[0].Fields["dns_qname"] != "api.github.com" {
		t.Fatalf("dns after invalid qnames = %+v", res.Events[0].Fields)
	}
	longEv := res.Events[1]
	if len(longEv.Fields["dns_upstream"]) != MaxFieldValueBytes {
		t.Fatalf("long dns field len = %d, want %d", len(longEv.Fields["dns_upstream"]), MaxFieldValueBytes)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "field value exceeds maximum length") {
		t.Fatalf("long dns field warnings = %v", res.Warnings)
	}

	oversizeLine := `{"T":"2025-12-02T14:22:31Z","QH":"api.github.com","QT":"A","Upstream":"` + strings.Repeat("x", MaxLineBytes+100) + `","Result":{}}`
	res, err = Parse(FormatDNS, strings.NewReader(oversizeLine+"\n"+`{"T":"2025-12-02T14:22:31Z","QH":"api.github.com","QT":"A","Result":{}}`+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 1 {
		t.Fatalf("dns oversize parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "line exceeds maximum length") {
		t.Fatalf("dns oversize warnings = %v", res.Warnings)
	}
}

func TestSuricataEVEVerificationFixtures(t *testing.T) {
	input := strings.Join([]string{
		`{"timestamp":"2025-12-02T14:22:31.123456+0000","flow_id":1923374056181492,"in_iface":"enp3s0","vlan":[100],"event_type":"alert","src_ip":"10.0.1.15","src_port":52144,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","alert":{"action":"allowed","gid":1,"signature_id":2031234,"rev":3,"signature":"ET MALWARE Helian C2 Activity","category":"A Network Trojan was detected","severity":1}}`,
		`{"timestamp":"2025-12-02T14:22:32.123456-0700","flow_id":1923374056181493,"event_type":"dns","src_ip":"10.0.1.15","src_port":52145,"dest_ip":"10.0.1.1","dest_port":53,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"version":2,"type":"query","id":42123,"rrname":"cfg.turbo-gateway.com","rrtype":"A","tx_id":12}}`,
		`{"timestamp":"2025-12-02T14:22:32.523456-0700","flow_id":1923374056181493,"event_type":"dns","src_ip":"10.0.1.1","src_port":53,"dest_ip":"10.0.1.15","dest_port":52145,"proto":"UDP","app_proto":"dns","host":"sensor-01","dns":{"version":2,"type":"answer","id":42123,"flags":"8180","qr":true,"rd":true,"ra":true,"opcode":0,"rrname":"cfg.turbo-gateway.com","rrtype":"A","rcode":"NOERROR","answers":[{"rrname":"cfg.turbo-gateway.com","rrtype":"A","ttl":300,"rdata":"93.184.216.34"}]}}`,
		`{"timestamp":"2025-12-02T14:22:33.500000+0000","flow_id":1923374056181494,"event_type":"tls","src_ip":"10.0.1.15","src_port":52146,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","tls":{"subject":"CN=cfg.turbo-gateway.com","issuerdn":"CN=Example CA","serial":"01A2","fingerprint":"aa:bb","sni":"cfg.turbo-gateway.com","version":"TLS 1.3","ja3":{"hash":"abc123","string":"771,4865-4866-4867,0-23-65281,29-23-24,0"},"ja3s":{"hash":"def456","string":"771,4865,43-51"},"notbefore":"2025-11-01T00:00:00Z","notafter":"2026-02-01T00:00:00Z","session_resumed":false}}`,
		`{"timestamp":"2025-12-02T14:22:34.000000+0000","flow_id":1923374056181495,"event_type":"http","src_ip":"10.0.1.15","src_port":52147,"dest_ip":"203.0.113.20","dest_port":80,"proto":"TCP","app_proto":"http","host":"sensor-01","http":{"hostname":"example.com","url":"/api/v1/beacon?id=7","http_user_agent":"Mozilla/5.0","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":128}}`,
		`{"timestamp":"2025-12-02T14:22:35.000000+0000","flow_id":1923374056181496,"event_type":"flow","src_ip":"10.0.1.15","src_port":52148,"dest_ip":"203.0.113.10","dest_port":443,"proto":"TCP","app_proto":"tls","host":"sensor-01","vlan":[100,200],"flow":{"pkts_toserver":12,"pkts_toclient":9,"bytes_toserver":1840,"bytes_toclient":1296,"start":"2025-12-02T14:22:30.000000+0000","end":"2025-12-02T14:22:35.000000+0000","age":5,"state":"closed","reason":"timeout","alerted":false}}`,
		`{"timestamp":"2025-12-02T14:23:00.000000+0000","event_type":"stats","stats":{"captured":100}}`,
		`{"timestamp":"2025-12-02T14:23:01.000000+0000","event_type":"stats","stats":{"captured":101}}`,
		`{"timestamp":"2025-12-02T14:23:02.000000+0000","event_type":"anomaly","anomaly":{"type":"decode","event":"test"}}`,
	}, "\n") + "\n"
	res, err := Parse(FormatSuricata, strings.NewReader(input), defaultOpts())
	if err != nil || len(res.Events) != 6 || res.ParseErrors != 0 {
		t.Fatalf("suricata res=%+v err=%v", res, err)
	}

	alert := res.Events[0]
	if alert.Source != "suricata" || alert.Category != "suricata_alert" || alert.Severity != models.SeverityCritical {
		t.Fatalf("suricata alert event = %+v", alert)
	}
	if alert.Hostname != "sensor-01" || alert.SrcIP != "10.0.1.15" || alert.Message != "ET MALWARE Helian C2 Activity" {
		t.Fatalf("suricata alert normalized = %+v", alert)
	}
	if !alert.Timestamp.Equal(time.Date(2025, 12, 2, 14, 22, 31, 123456000, time.UTC)) {
		t.Fatalf("suricata alert timestamp = %v", alert.Timestamp)
	}
	for key, want := range map[string]string{
		"event_type": "alert", "flow_id": "1923374056181492", "src_port": "52144", "dest_port": "443",
		"vlan":               "100",
		"alert.signature_id": "2031234", "alert.gid": "1", "alert.rev": "3",
		"alert.severity": "1", "alert.action": "allowed",
		"alert.signature": "ET MALWARE Helian C2 Activity",
		"alert.category":  "A Network Trojan was detected",
	} {
		if got := alert.Fields[key]; got != want {
			t.Fatalf("suricata alert field %s = %q, want %q", key, got, want)
		}
	}

	dnsEv := res.Events[1]
	if dnsEv.Category != "suricata_dns" || dnsEv.Severity != models.SeverityInfo {
		t.Fatalf("suricata dns event = %+v", dnsEv)
	}
	if !dnsEv.Timestamp.Equal(time.Date(2025, 12, 2, 21, 22, 32, 123456000, time.UTC)) {
		t.Fatalf("suricata dns timestamp = %v", dnsEv.Timestamp)
	}
	for key, want := range map[string]string{
		"flow_id": "1923374056181493", "dns.type": "query", "dns.id": "42123",
		"dns.rrname": "cfg.turbo-gateway.com", "dns.rrtype": "A",
		"dns_qname": "cfg.turbo-gateway.com", "dns_tld": "com", "dns_label_count": "3",
		"dns_max_label_len": "13", "dns_total_len": "21", "dns_digit_ratio_pct": "0",
		"dns_consonant_ratio_pct": "57", "dns_looks_base32_or_hex": "false",
	} {
		if got := dnsEv.Fields[key]; got != want {
			t.Fatalf("suricata dns field %s = %q, want %q", key, got, want)
		}
	}
	for _, key := range []string{"dns.rcode", "dns.rdata", "dns.answers_count"} {
		if _, exists := dnsEv.Fields[key]; exists {
			t.Fatalf("suricata dns query unexpected response field %s: %+v", key, dnsEv.Fields)
		}
	}

	dnsAnswer := res.Events[2]
	if dnsAnswer.Category != "suricata_dns" || dnsAnswer.Severity != models.SeverityInfo {
		t.Fatalf("suricata dns answer event = %+v", dnsAnswer)
	}
	if !dnsAnswer.Timestamp.Equal(time.Date(2025, 12, 2, 21, 22, 32, 523456000, time.UTC)) {
		t.Fatalf("suricata dns answer timestamp = %v", dnsAnswer.Timestamp)
	}
	for key, want := range map[string]string{
		"flow_id": "1923374056181493", "dns.type": "answer", "dns.id": "42123",
		"dns.flags": "8180", "dns.qr": "true", "dns.rcode": "NOERROR",
		"dns.rrname": "cfg.turbo-gateway.com", "dns.rrtype": "A", "dns.answers_count": "1",
		"dns_qname": "cfg.turbo-gateway.com", "dns_tld": "com", "dns_label_count": "3",
		"dns_max_label_len": "13", "dns_total_len": "21", "dns_digit_ratio_pct": "0",
		"dns_consonant_ratio_pct": "57", "dns_looks_base32_or_hex": "false",
	} {
		if got := dnsAnswer.Fields[key]; got != want {
			t.Fatalf("suricata dns answer field %s = %q, want %q", key, got, want)
		}
	}

	tlsEv := res.Events[3]
	if tlsEv.Category != "suricata_tls" {
		t.Fatalf("suricata tls category = %q", tlsEv.Category)
	}
	for key, want := range map[string]string{
		"tls.sni": "cfg.turbo-gateway.com", "tls.version": "TLS 1.3",
		"tls.subject": "CN=cfg.turbo-gateway.com", "tls.issuerdn": "CN=Example CA",
		"tls.ja3": "abc123", "tls.ja3s": "def456", "tls.session_resumed": "false",
	} {
		if got := tlsEv.Fields[key]; got != want {
			t.Fatalf("suricata tls field %s = %q, want %q", key, got, want)
		}
	}
	if tlsEv.Message != "TLS cfg.turbo-gateway.com" {
		t.Fatalf("suricata tls message = %q", tlsEv.Message)
	}

	httpEv := res.Events[4]
	if httpEv.Category != "suricata_http" {
		t.Fatalf("suricata http category = %q", httpEv.Category)
	}
	for key, want := range map[string]string{
		"http.hostname": "example.com", "http.url": "/api/v1/beacon?id=7",
		"http.http_method": "GET", "http.status": "200", "http.length": "128",
		"http.http_user_agent": "Mozilla/5.0", "http.http_content_type": "application/json",
	} {
		if got := httpEv.Fields[key]; got != want {
			t.Fatalf("suricata http field %s = %q, want %q", key, got, want)
		}
	}
	if httpEv.Message != "HTTP GET example.com/api/v1/beacon?id=7" {
		t.Fatalf("suricata http message = %q", httpEv.Message)
	}

	flowEv := res.Events[5]
	if flowEv.Category != "suricata_flow" || flowEv.Message != "Flow tls" {
		t.Fatalf("suricata flow event = %+v", flowEv)
	}
	for key, want := range map[string]string{
		"flow_id": "1923374056181496", "vlan": "100,200",
		"pkts_toserver": "12", "pkts_toclient": "9",
		"bytes_toserver": "1840", "bytes_toclient": "1296",
		"start": "2025-12-02T14:22:30.000000+0000", "end": "2025-12-02T14:22:35.000000+0000",
		"age": "5", "state": "closed", "reason": "timeout", "alerted": "false",
	} {
		if got := flowEv.Fields[key]; got != want {
			t.Fatalf("suricata flow field %s = %q, want %q", key, got, want)
		}
	}

	warns := strings.Join(res.Warnings, "|")
	if strings.Count(warns, "suricata: skipped unsupported event_type stats") != 1 {
		t.Fatalf("stats warnings not deduplicated: %v", res.Warnings)
	}
	if !strings.Contains(warns, "suricata: skipped unsupported event_type anomaly") {
		t.Fatalf("missing anomaly warning: %v", res.Warnings)
	}
}

func TestSuricataTruncatedRRNameOmitsDNSFeatures(t *testing.T) {
	line := `{"timestamp":"2025-12-02T14:22:32+0000","flow_id":1923374056181497,"event_type":"dns","dns":{"version":2,"type":"query","id":1,"rrname":"cfg.turbo-gatewa","rrname_truncated":true,"rrtype":"A"}}`
	res, err := Parse(FormatSuricata, strings.NewReader(line+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("suricata truncated rrname parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
	ev := res.Events[0]
	if ev.Fields["dns_rrname_truncated"] != "true" || ev.Fields["dns.rrname"] != "cfg.turbo-gatewa" {
		t.Fatalf("truncated rrname fields = %+v", ev.Fields)
	}
	for _, key := range []string{
		"dns_qname", "dns_tld", "dns_label_count", "dns_max_label_len",
		"dns_total_len", "dns_digit_ratio_pct", "dns_consonant_ratio_pct", "dns_looks_base32_or_hex",
	} {
		if _, exists := ev.Fields[key]; exists {
			t.Fatalf("truncated rrname emitted computed field %s: %+v", key, ev.Fields)
		}
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "suricata: skipped DNS features for truncated rrname") {
		t.Fatalf("truncated rrname warnings = %v", res.Warnings)
	}
}

func TestSuricataFlattenedTLSJa3StringFallback(t *testing.T) {
	line := `{"timestamp":"2025-12-02T14:22:33+0000","flow_id":1923374056181498,"event_type":"tls","tls":{"sni":"example.com","ja3":"abc123","ja3s":"def456"}}`
	res, err := Parse(FormatSuricata, strings.NewReader(line+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("suricata flattened ja3 parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
	ev := res.Events[0]
	if ev.Fields["tls.ja3"] != "abc123" || ev.Fields["tls.ja3s"] != "def456" {
		t.Fatalf("flattened ja3 fields = %+v", ev.Fields)
	}
}

func TestSuricataDefaultSourceRespected(t *testing.T) {
	line := `{"timestamp":"2025-12-02T14:22:33+0000","flow_id":1923374056181499,"event_type":"tls","tls":{"sni":"example.com"}}`
	opts := defaultOpts()
	opts.DefaultSource = "sensor-a"
	res, err := Parse(FormatSuricata, strings.NewReader(line+"\n"), opts)
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("suricata custom source parsed=%d err=%v", len(res.Events), err)
	}
	if res.Events[0].Source != "sensor-a" {
		t.Fatalf("source = %q, want sensor-a", res.Events[0].Source)
	}
	defRes, err := Parse(FormatSuricata, strings.NewReader(line+"\n"), defaultOpts())
	if err != nil || len(defRes.Events) != 1 || defRes.Events[0].Source != "suricata" {
		t.Fatalf("suricata default source = %+v err=%v", defRes.Events, err)
	}
}

func TestSuricataMalformedMissingTypeBoundsAndPrecision(t *testing.T) {
	res, err := Parse(FormatSuricata, strings.NewReader("not-json\n"+`{"flow_id":1}`+"\n"+`{"event_type":""}`+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 0 || res.ParseErrors != 3 {
		t.Fatalf("suricata malformed parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}

	badDNS := `{"timestamp":"2025-12-02T14:22:32+0000","flow_id":1923374056181497,"event_type":"dns","dns":{"rrname":"` + strings.Repeat("a", 254) + `","rrtype":"A"}}`
	res, err = Parse(FormatSuricata, strings.NewReader(badDNS+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("suricata bad rrname parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
	badEv := res.Events[0]
	for _, key := range []string{"dns_qname", "dns_tld", "dns_digit_ratio_pct", "dns_looks_base32_or_hex"} {
		if _, exists := badEv.Fields[key]; exists {
			t.Fatalf("bad rrname emitted computed field %s: %+v", key, badEv.Fields)
		}
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "invalid dns rrname") {
		t.Fatalf("bad rrname warnings = %v", res.Warnings)
	}

	longURL := strings.Repeat("u", 600)
	httpLine := `{"timestamp":"2025-12-02T14:22:34+0000","flow_id":1923374056181498,"event_type":"http","http":{"hostname":"example.com","url":"` + longURL + `","http_method":"GET"}}`
	res, err = Parse(FormatSuricata, strings.NewReader(httpLine+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("suricata long value parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
	if len(res.Events[0].Fields["http.url"]) != MaxFieldValueBytes || len(res.Events[0].Fields) > MaxFieldsPerEvent {
		t.Fatalf("suricata long http fields len=%d url=%d", len(res.Events[0].Fields), len(res.Events[0].Fields["http.url"]))
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "field value exceeds maximum length") {
		t.Fatalf("suricata long value warnings = %v", res.Warnings)
	}

	oversize := `{"event_type":"alert","padding":"` + strings.Repeat("p", MaxLineBytes+100) + `"}`
	valid := `{"timestamp":"2025-12-02T14:22:31+0000","event_type":"alert","flow_id":1923374056181499,"alert":{"signature":"ok","severity":3}}`
	res, err = Parse(FormatSuricata, strings.NewReader(oversize+"\n"+valid+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 1 {
		t.Fatalf("suricata oversize parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "line exceeds maximum length") {
		t.Fatalf("suricata oversize warnings = %v", res.Warnings)
	}

	// Synthetic 64-bit flow_id and signature_id beyond 2^53 must not lose precision.
	precise := `{"timestamp":"2025-12-02T14:22:31.123456+0000","flow_id":9007199254740993,"event_type":"alert","src_ip":"198.51.100.7","src_port":443,"dest_ip":"10.0.1.15","dest_port":54321,"proto":"TCP","alert":{"signature_id":9007199254740994,"gid":1,"rev":2,"signature":"Synthetic 64-bit precision","severity":2}}`
	res, err = Parse(FormatSuricata, strings.NewReader(precise+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("suricata precision res=%+v err=%v", res, err)
	}
	ev := res.Events[0]
	for key, want := range map[string]string{
		"flow_id": "9007199254740993", "alert.signature_id": "9007199254740994",
		"alert.gid": "1", "alert.rev": "2", "src_port": "443", "dest_port": "54321",
	} {
		if got := ev.Fields[key]; got != want {
			t.Fatalf("suricata precise field %s = %q, want %q", key, got, want)
		}
	}
	if ev.Severity != models.SeverityHigh {
		t.Fatalf("suricata severity mapping = %q", ev.Severity)
	}
}

func TestSuricataSeverityMappingAndHelianDec2Domains(t *testing.T) {
	for sev, want := range map[int]models.Severity{
		1: models.SeverityCritical,
		2: models.SeverityHigh,
		3: models.SeverityMedium,
		4: models.SeverityLow,
		7: models.SeverityLow,
		0: models.SeverityInfo,
	} {
		line := `{"timestamp":"2025-12-02T14:22:31+0000","event_type":"alert","flow_id":1923374056181492,"alert":{"signature_id":1,"signature":"s","severity":` + string(rune('0'+sev)) + `}}`
		res, err := Parse(FormatSuricata, strings.NewReader(line+"\n"), defaultOpts())
		if err != nil || len(res.Events) != 1 {
			t.Fatalf("severity %d res=%+v err=%v", sev, res, err)
		}
		if res.Events[0].Severity != want {
			t.Fatalf("severity %d = %q, want %q", sev, res.Events[0].Severity, want)
		}
	}

	for _, tc := range []struct {
		qname      string
		wantBase32 bool
		wantDGA    bool
	}{
		{"cfg.turbo-gateway.com", false, false},
		{"pub-a9f8c7d6e5b4a3c2.r2.dev", false, false},
		{"deadbeefcafe1234.r2.dev", true, false},
		{"xqzvtbknmwrphglfdq.com", false, true},
		{"api.github.com", false, false},
	} {
		feats, err := ComputeDNSFeatures(tc.qname)
		if err != nil {
			t.Fatalf("ComputeDNSFeatures(%q) err = %v", tc.qname, err)
		}
		if feats.LooksBase32OrHex != tc.wantBase32 {
			t.Fatalf("%s base32/hex = %v, want %v", tc.qname, feats.LooksBase32OrHex, tc.wantBase32)
		}
		isDGA := feats.MaxLabelLen >= 16 && feats.ConsonantRatioPct >= 75
		if isDGA != tc.wantDGA {
			t.Fatalf("%s DGA heuristic = %v, want %v (features=%+v)", tc.qname, isDGA, tc.wantDGA, feats)
		}
	}
}
