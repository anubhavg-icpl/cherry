package ids

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// EVE contract: only alerts are kept, in packet-time order, with the host
// taken from HTTP, then TLS SNI, then DNS; non-alert and broken lines skipped.
func TestEVEAlertsAreParsedInTimeOrder(t *testing.T) {
	eve := `{"timestamp":"2026-12-06T00:10:02.500000+0530","event_type":"alert","src_ip":"192.168.222.10","src_port":40000,"dest_ip":"203.0.113.9","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"signature_id":2,"rev":1,"signature":"TLS to C2","category":"A Network Trojan was detected","severity":1},"tls":{"sni":"c2.example"}}
{"timestamp":"2026-12-06T00:10:01.000000+0530","event_type":"flow","src_ip":"x"}
not json
{"timestamp":"2026-12-06T00:10:01.250000+0530","event_type":"alert","src_ip":"192.168.222.10","src_port":40001,"dest_ip":"203.0.113.8","dest_port":80,"proto":"TCP","app_proto":"http","alert":{"signature_id":1,"rev":3,"signature":"Loader check-in","category":"Malware Command and Control Activity Detected","severity":2},"http":{"hostname":"gate.example","url":"/gate.php"}}
{"timestamp":"2026-12-06T00:10:03.000000+0530","event_type":"alert","src_ip":"192.168.222.10","src_port":5353,"dest_ip":"192.168.222.1","dest_port":53,"proto":"UDP","app_proto":"dns","alert":{"signature_id":3,"signature":"DGA lookup","severity":3},"dns":{"queries":[{"rrname":"abc.example"}]}}
`
	as, err := parseEVE(strings.NewReader(eve))
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 3 {
		t.Fatalf("alerts: %+v", as)
	}
	want := time.Date(2026, 12, 6, 0, 10, 1, 250e6, time.FixedZone("", 19800)).UnixMilli()
	a := as[0]
	if a.SID != 1 || a.TS != want || a.Host != "gate.example" || a.URL != "/gate.php" || a.Dst != "203.0.113.8:80" ||
		a.Severity != 2 || a.Category != "Malware Command and Control Activity Detected" || a.Rev != 3 {
		t.Fatalf("first: %+v", a)
	}
	if as[1].Host != "c2.example" || as[2].Host != "abc.example" || as[2].Proto != "UDP" {
		t.Fatalf("hosts: %+v", as)
	}
}

// Every *.rules file, at any depth, ends up in the one file Suricata loads;
// a folder with none prepares nothing.
func TestPrepareJoinsEveryRulesFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "README"), []byte("x"), 0o644)
	out := filepath.Join(t.TempDir(), "all.rules")
	if n, err := Prepare(dir, out); n != 0 || err != nil {
		t.Fatalf("no rules: %d %v", n, err)
	}
	os.MkdirAll(filepath.Join(dir, "et", "open"), 0o755)
	os.WriteFile(filepath.Join(dir, "et", "open", "emerging-malware.rules"), []byte("alert ip any any -> any any (msg:\"A\"; sid:1;)"), 0o644)
	os.WriteFile(filepath.Join(dir, "local.rules"), []byte("alert ip any any -> any any (msg:\"B\"; sid:2;)"), 0o644)
	n, err := Prepare(dir, out)
	b, _ := os.ReadFile(out)
	if n != 2 || err != nil || !strings.Contains(string(b), "sid:1;") || !strings.Contains(string(b), "sid:2;") || strings.Contains(string(b), "x\n") {
		t.Fatalf("%d %v %q", n, err, b)
	}
}

// The real suricata over a real capture: dumpcap would need a bridge, so the
// PCAP is written by hand (one HTTP request, Ethernet/IPv4/TCP) and a rule in
// a nested rules folder must fire on it.
func TestRealSuricataAlertsOnACapture(t *testing.T) {
	exe, err := exec.LookPath("suricata")
	if err != nil {
		t.Skip("suricata not on PATH")
	}
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	os.MkdirAll(filepath.Join(rules, "et"), 0o755)
	os.WriteFile(filepath.Join(rules, "et", "local.rules"), []byte(
		`alert http any any -> any any (msg:"CHERRY test check-in"; flow:to_server; http.uri; content:"/gate.php"; classtype:trojan-activity; sid:9000030; rev:1;)`+"\n"), 0o644)
	all := filepath.Join(dir, "all.rules")
	if n, err := Prepare(rules, all); n != 1 || err != nil {
		t.Fatalf("prepare: %d %v", n, err)
	}
	pc := filepath.Join(dir, "run.pcap")
	if err := os.WriteFile(pc, httpPCAP("GET /gate.php?id=1 HTTP/1.1\r\nHost: c2.cherry-test.org\r\n\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	as, err := Runner{Exe: exe, Rules: all}.Alerts(context.Background(), pc)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) == 0 || as[0].SID != 9000030 || as[0].Host != "c2.cherry-test.org" || as[0].URL != "/gate.php?id=1" {
		t.Fatalf("alerts: %+v", as)
	}
}

// httpPCAP is a classic libpcap file (Ethernet) of one TCP connection
// 192.168.222.10:40000 -> 203.0.113.8:80: handshake, req, a 200 reply, FIN.
func httpPCAP(req string) []byte {
	le := binary.LittleEndian
	var b bytes.Buffer
	hdr := make([]byte, 24)
	le.PutUint32(hdr[0:], 0xa1b2c3d4)
	le.PutUint16(hdr[4:], 2)
	le.PutUint16(hdr[6:], 4)
	le.PutUint32(hdr[16:], 65535)
	le.PutUint32(hdr[20:], 1) // LINKTYPE_ETHERNET
	b.Write(hdr)
	cli, srv := [4]byte{192, 168, 222, 10}, [4]byte{203, 0, 113, 8}
	const syn, ack, psh, fin = 0x02, 0x10, 0x08, 0x01
	cseq, sseq := uint32(1000), uint32(5000)
	resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	sec := uint32(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC).Unix())
	n := uint32(0)
	pkt := func(fromCli bool, flags byte, seq, ackN uint32, data string) {
		src, dst, sp, dp := cli, srv, uint16(40000), uint16(80)
		if !fromCli {
			src, dst, sp, dp = srv, cli, 80, 40000
		}
		tcp := make([]byte, 20)
		binary.BigEndian.PutUint16(tcp[0:], sp)
		binary.BigEndian.PutUint16(tcp[2:], dp)
		binary.BigEndian.PutUint32(tcp[4:], seq)
		binary.BigEndian.PutUint32(tcp[8:], ackN)
		tcp[12] = 5 << 4
		tcp[13] = flags
		binary.BigEndian.PutUint16(tcp[14:], 65535)
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(40+len(data)))
		ip[8], ip[9] = 64, 6
		copy(ip[12:], src[:])
		copy(ip[16:], dst[:])
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(ip[i:]))
		}
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
		eth := []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0}
		if !fromCli {
			eth = []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}
		}
		frame := append(append(append(eth, ip...), tcp...), data...)
		rec := make([]byte, 16)
		n++
		le.PutUint32(rec[0:], sec)
		le.PutUint32(rec[4:], n*1000)
		le.PutUint32(rec[8:], uint32(len(frame)))
		le.PutUint32(rec[12:], uint32(len(frame)))
		b.Write(rec)
		b.Write(frame)
	}
	pkt(true, syn, cseq, 0, "")
	pkt(false, syn|ack, sseq, cseq+1, "")
	pkt(true, ack, cseq+1, sseq+1, "")
	pkt(true, psh|ack, cseq+1, sseq+1, req)
	pkt(false, ack, sseq+1, cseq+1+uint32(len(req)), "")
	pkt(false, psh|ack, sseq+1, cseq+1+uint32(len(req)), resp)
	pkt(true, ack, cseq+1+uint32(len(req)), sseq+1+uint32(len(resp)), "")
	pkt(true, fin|ack, cseq+1+uint32(len(req)), sseq+1+uint32(len(resp)), "")
	pkt(false, fin|ack, sseq+1+uint32(len(resp)), cseq+2+uint32(len(req)), "")
	pkt(true, ack, cseq+2+uint32(len(req)), sseq+2+uint32(len(resp)), "")
	return b.Bytes()
}
