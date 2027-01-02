package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// 1. Reading capture files (classic pcap and pcapng)
// ---------------------------------------------------------------------------

type packet struct {
	link uint32
	data []byte
}

func readCapture(path string) ([]packet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) < 12 {
		return nil, fmt.Errorf("file is too short")
	}
	switch binary.LittleEndian.Uint32(raw[:4]) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		return readPcap(raw, binary.LittleEndian)
	case 0xd4c3b2a1, 0x4d3cb2a1:
		return readPcap(raw, binary.BigEndian)
	case 0x0a0d0d0a:
		return readPcapng(raw)
	}
	return nil, fmt.Errorf("not a pcap or pcapng file")
}

func readPcap(raw []byte, order binary.ByteOrder) ([]packet, error) {
	if len(raw) < 24 {
		return nil, fmt.Errorf("pcap header is too short")
	}
	link := order.Uint32(raw[20:24]) & 0x0fffffff
	var packets []packet
	pos := 24
	for pos+16 <= len(raw) {
		captured := int(order.Uint32(raw[pos+8 : pos+12]))
		pos += 16
		if captured < 0 || pos+captured > len(raw) {
			break
		}
		packets = append(packets, packet{link, raw[pos : pos+captured]})
		pos += captured
	}
	return packets, nil
}

func readPcapng(raw []byte) ([]packet, error) {
	var order binary.ByteOrder = binary.LittleEndian
	var links []uint32
	var packets []packet
	pos := 0
	for pos+12 <= len(raw) {
		if raw[pos] == 0x0a && raw[pos+1] == 0x0d && raw[pos+2] == 0x0d && raw[pos+3] == 0x0a {
			// section header block: its byte-order magic tells us how to read the file
			if binary.LittleEndian.Uint32(raw[pos+8:pos+12]) == 0x1a2b3c4d {
				order = binary.LittleEndian
			} else {
				order = binary.BigEndian
			}
			links = nil
		}
		blockType := order.Uint32(raw[pos : pos+4])
		total := int(order.Uint32(raw[pos+4 : pos+8]))
		if total < 12 || pos+total > len(raw) {
			break
		}
		body := raw[pos+8 : pos+total-4]
		switch blockType {
		case 1: // interface description block
			if len(body) >= 2 {
				links = append(links, uint32(order.Uint16(body[0:2])))
			}
		case 6: // enhanced packet block
			if len(body) >= 20 {
				iface := int(order.Uint32(body[0:4]))
				captured := int(order.Uint32(body[12:16]))
				if iface < len(links) && captured >= 0 && 20+captured <= len(body) {
					packets = append(packets, packet{links[iface], body[20 : 20+captured]})
				}
			}
		case 3: // simple packet block
			if len(body) >= 4 && len(links) > 0 {
				packets = append(packets, packet{links[0], body[4:]})
			}
		}
		pos += total
	}
	return packets, nil
}

// ---------------------------------------------------------------------------
// 2. Ethernet / IP / TCP decoding and TCP stream reassembly
// ---------------------------------------------------------------------------

type tcpSegment struct {
	src, dst         string
	srcPort, dstPort uint16
	seq              uint32
	syn              bool
	payload          []byte
}

func decodeTCP(p packet) (tcpSegment, bool) {
	var seg tcpSegment
	data := p.data
	switch p.link {
	case 1: // Ethernet
		if len(data) < 14 {
			return seg, false
		}
		etherType := binary.BigEndian.Uint16(data[12:14])
		offset := 14
		for etherType == 0x8100 || etherType == 0x88a8 { // VLAN tags
			if len(data) < offset+4 {
				return seg, false
			}
			etherType = binary.BigEndian.Uint16(data[offset+2 : offset+4])
			offset += 4
		}
		if etherType != 0x0800 && etherType != 0x86dd {
			return seg, false
		}
		data = data[offset:]
	case 0: // BSD loopback
		if len(data) < 4 {
			return seg, false
		}
		data = data[4:]
	case 101, 12, 14: // raw IP
	case 113: // Linux cooked capture
		if len(data) < 16 {
			return seg, false
		}
		data = data[16:]
	default:
		return seg, false
	}
	if len(data) < 1 {
		return seg, false
	}

	var tcp []byte
	switch data[0] >> 4 {
	case 4:
		if len(data) < 20 {
			return seg, false
		}
		headerLen := int(data[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(data[2:4]))
		fragment := binary.BigEndian.Uint16(data[6:8]) & 0x1fff
		if data[9] != 6 || headerLen < 20 || len(data) < headerLen || fragment != 0 {
			return seg, false
		}
		if total > len(data) || total < headerLen {
			total = len(data)
		}
		seg.src = net.IP(data[12:16]).String()
		seg.dst = net.IP(data[16:20]).String()
		tcp = data[headerLen:total]
	case 6:
		if len(data) < 40 || data[6] != 6 {
			return seg, false
		}
		end := 40 + int(binary.BigEndian.Uint16(data[4:6]))
		if end > len(data) {
			end = len(data)
		}
		seg.src = net.IP(data[8:24]).String()
		seg.dst = net.IP(data[24:40]).String()
		tcp = data[40:end]
	default:
		return seg, false
	}
	if len(tcp) < 20 {
		return seg, false
	}
	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < 20 || len(tcp) < dataOffset {
		return seg, false
	}
	seg.srcPort = binary.BigEndian.Uint16(tcp[0:2])
	seg.dstPort = binary.BigEndian.Uint16(tcp[2:4])
	seg.seq = binary.BigEndian.Uint32(tcp[4:8])
	seg.syn = tcp[13]&0x02 != 0
	seg.payload = tcp[dataOffset:]
	return seg, true
}

type stream struct {
	src, dst         string
	srcPort, dstPort uint16
	segments         []tcpSegment
	hasSyn           bool
	isn              uint32
}

// assemble puts the segments of one direction back in order and drops retransmissions.
func (s *stream) assemble() []byte {
	if len(s.segments) == 0 {
		return nil
	}
	base := s.segments[0].seq
	if s.hasSyn {
		base = s.isn + 1
	} else {
		for _, seg := range s.segments {
			if int32(seg.seq-base) < 0 {
				base = seg.seq
			}
		}
	}
	type piece struct {
		rel  int64
		data []byte
	}
	var pieces []piece
	for _, seg := range s.segments {
		if len(seg.payload) > 0 {
			pieces = append(pieces, piece{int64(int32(seg.seq - base)), seg.payload})
		}
	}
	sort.Slice(pieces, func(i, j int) bool { return pieces[i].rel < pieces[j].rel })
	var out []byte
	next := int64(0)
	for _, p := range pieces {
		if p.rel > next {
			break // a packet is missing, stop here
		}
		end := p.rel + int64(len(p.data))
		if end <= next {
			continue
		}
		out = append(out, p.data[next-p.rel:]...)
		next = end
	}
	return out
}

type connection struct {
	streams []*stream
}

func buildConnections(packets []packet) []*connection {
	streams := map[string]*stream{}
	var order []string
	for _, p := range packets {
		seg, ok := decodeTCP(p)
		if !ok {
			continue
		}
		key := fmt.Sprintf("%s|%d|%s|%d", seg.src, seg.srcPort, seg.dst, seg.dstPort)
		s := streams[key]
		if s == nil {
			s = &stream{src: seg.src, dst: seg.dst, srcPort: seg.srcPort, dstPort: seg.dstPort}
			streams[key] = s
			order = append(order, key)
		}
		if seg.syn {
			s.hasSyn = true
			s.isn = seg.seq
		}
		s.segments = append(s.segments, seg)
	}

	conns := map[string]*connection{}
	var connOrder []string
	for _, key := range order {
		s := streams[key]
		a := fmt.Sprintf("%s:%d", s.src, s.srcPort)
		b := fmt.Sprintf("%s:%d", s.dst, s.dstPort)
		if a > b {
			a, b = b, a
		}
		id := a + "<>" + b
		c := conns[id]
		if c == nil {
			c = &connection{}
			conns[id] = c
			connOrder = append(connOrder, id)
		}
		c.streams = append(c.streams, s)
	}
	out := make([]*connection, 0, len(connOrder))
	for _, id := range connOrder {
		out = append(out, conns[id])
	}
	return out
}

// ---------------------------------------------------------------------------
// 3. TLS parsing
// ---------------------------------------------------------------------------

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		r.b = nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() int {
	b := r.take(1)
	if r.bad || len(b) < 1 {
		return 0
	}
	return int(b[0])
}

func (r *reader) u16() int {
	b := r.take(2)
	if r.bad || len(b) < 2 {
		return 0
	}
	return int(b[0])<<8 | int(b[1])
}

func (r *reader) u24() int {
	b := r.take(3)
	if r.bad || len(b) < 3 {
		return 0
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}

type extension struct {
	typ  int
	data []byte
}

func parseExtensions(r *reader) []extension {
	if len(r.b) < 2 {
		return nil
	}
	block := &reader{b: r.take(r.u16())}
	var out []extension
	for len(block.b) >= 4 && !block.bad {
		t := block.u16()
		d := block.take(block.u16())
		if block.bad {
			break
		}
		out = append(out, extension{t, d})
	}
	return out
}

// handshakeBytes joins the handshake records of one direction. It stops at the first
// ChangeCipherSpec, alert or application-data record, because everything after that is encrypted.
func handshakeBytes(data []byte) []byte {
	var hs []byte
	for len(data) >= 5 {
		if data[0] != 0x16 || data[1] != 3 {
			break
		}
		n := int(data[3])<<8 | int(data[4])
		if len(data) < 5+n {
			break
		}
		hs = append(hs, data[5:5+n]...)
		data = data[5+n:]
	}
	return hs
}

type message struct {
	typ  byte
	body []byte
}

func handshakeMessages(hs []byte) []message {
	var out []message
	for len(hs) >= 4 {
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs) < 4+n {
			break
		}
		out = append(out, message{hs[0], hs[4 : 4+n]})
		hs = hs[4+n:]
	}
	return out
}

type clientHello struct {
	suites    []uint16
	sni       string
	versions  []uint16
	groups    []uint16
	keyShares []uint16
}

func parseClientHello(body []byte) *clientHello {
	r := &reader{b: body}
	ch := &clientHello{}
	r.u16() // legacy version
	r.take(32)
	r.take(r.u8())
	suites := &reader{b: r.take(r.u16())}
	for len(suites.b) >= 2 {
		ch.suites = append(ch.suites, uint16(suites.u16()))
	}
	r.take(r.u8())
	if r.bad {
		return nil
	}
	for _, e := range parseExtensions(r) {
		er := &reader{b: e.data}
		switch e.typ {
		case 0: // server_name
			er.u16()
			er.u8()
			name := er.take(er.u16())
			if !er.bad {
				ch.sni = string(name)
			}
		case 10: // supported_groups
			list := &reader{b: er.take(er.u16())}
			for len(list.b) >= 2 {
				ch.groups = append(ch.groups, uint16(list.u16()))
			}
		case 43: // supported_versions
			list := &reader{b: er.take(er.u8())}
			for len(list.b) >= 2 {
				ch.versions = append(ch.versions, uint16(list.u16()))
			}
		case 51: // key_share
			list := &reader{b: er.take(er.u16())}
			for len(list.b) >= 4 {
				group := list.u16()
				list.take(list.u16())
				ch.keyShares = append(ch.keyShares, uint16(group))
			}
		}
	}
	return ch
}

type serverHello struct {
	version    uint16
	negotiated uint16
	cipher     uint16
	group      uint16
}

func parseServerHello(body []byte) *serverHello {
	r := &reader{b: body}
	sh := &serverHello{}
	sh.version = uint16(r.u16())
	r.take(32)
	r.take(r.u8())
	sh.cipher = uint16(r.u16())
	r.u8() // compression method
	if r.bad {
		return nil
	}
	sh.negotiated = sh.version
	for _, e := range parseExtensions(r) {
		switch e.typ {
		case 43: // supported_versions: the version the server picked
			if len(e.data) >= 2 {
				sh.negotiated = binary.BigEndian.Uint16(e.data[:2])
			}
		case 51: // key_share: the key exchange group the server picked
			if len(e.data) >= 2 {
				sh.group = binary.BigEndian.Uint16(e.data[:2])
			}
		}
	}
	return sh
}

type certInfo struct {
	keyAlgo string
	keySize int
	sigHash string
	subject string
	issuer  string
	expires string
	expired bool
	chain   []*certInfo // intermediate and root certificates sent by the server
}

// parseCertificateMessage reads the whole chain: the server certificate first, then its issuers.
func parseCertificateMessage(body []byte) *certInfo {
	r := &reader{b: body}
	list := &reader{b: r.take(r.u24())}
	var leaf *certInfo
	for len(list.b) >= 3 && !list.bad {
		info := parseOneCertificate(list.take(list.u24()))
		if info == nil {
			break
		}
		if leaf == nil {
			leaf = info
		} else {
			leaf.chain = append(leaf.chain, info)
		}
	}
	return leaf
}

func parseOneCertificate(der []byte) *certInfo {
	if len(der) == 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	info := &certInfo{
		subject: cert.Subject.String(),
		issuer:  cert.Issuer.String(),
		expires: cert.NotAfter.UTC().Format("2006-01-02"),
		expired: time.Now().After(cert.NotAfter),
	}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		info.keyAlgo, info.keySize = "RSA", key.N.BitLen()
	case *ecdsa.PublicKey:
		info.keyAlgo, info.keySize = "ECC", key.Curve.Params().BitSize
	case ed25519.PublicKey:
		info.keyAlgo, info.keySize = "ECC", 256
	default:
		info.keyAlgo = "unknown"
	}
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA:
		info.sigHash = "MD5"
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		info.sigHash = "SHA-1"
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256, x509.DSAWithSHA256:
		info.sigHash = "SHA-256"
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		info.sigHash = "SHA-384"
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		info.sigHash = "SHA-512"
	}
	return info
}

// ---------------------------------------------------------------------------
// 4. Names and risk rules
// ---------------------------------------------------------------------------

func versionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLSv1.3"
	case 0x0303:
		return "TLSv1.2"
	case 0x0302:
		return "TLSv1.1"
	case 0x0301:
		return "TLSv1"
	case 0x0300:
		return "SSLv3"
	}
	return fmt.Sprintf("TLS-0x%04x", v)
}

func groupName(g uint16) string {
	names := map[uint16]string{
		23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448",
		0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
		0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
		0x6399: "X25519Kyber768Draft00",
	}
	if n, ok := names[g]; ok {
		return n
	}
	return fmt.Sprintf("group-0x%04x", g)
}

func isHybridPQC(g uint16) bool {
	return g == 0x11eb || g == 0x11ec || g == 0x11ed || g == 0x6399
}

func cipherName(id uint16) string {
	name := tls.CipherSuiteName(id)
	if strings.HasPrefix(name, "0x") {
		return fmt.Sprintf("0x%04x", id)
	}
	return name
}

func cipherAlgorithm(name string) string {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "RC4"):
		return "RC4"
	case strings.Contains(upper, "DES"):
		return "DES"
	case strings.Contains(upper, "AES"):
		return "AES"
	case strings.Contains(upper, "CHACHA20"):
		return "ChaCha20"
	}
	return name
}

func weakCipher(name string) bool {
	upper := strings.ToUpper(name)
	for _, word := range []string{"RC4", "DES", "MD5", "NULL", "EXPORT", "ANON"} {
		if strings.Contains(upper, word) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// 5. Turning one TLS handshake into findings
// ---------------------------------------------------------------------------

type Finding struct {
	File        string `json:"file"`
	Algorithm   string `json:"algorithm"`
	Risk        string `json:"risk"`
	Reason      string `json:"reason"`
	CipherSuite string `json:"cipher_suite,omitempty"`
	KeySize     int    `json:"key_size,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	Expires     string `json:"expires,omitempty"`
	Expired     *bool  `json:"expired,omitempty"`
	SNI         string `json:"sni,omitempty"`
	ChainPos    int    `json:"chain_position,omitempty"` // 0 = server certificate
}

func analyse(c *connection) []Finding {
	var clientStream, serverStream *stream
	var ch *clientHello
	var sh *serverHello
	var cert *certInfo
	var skeGroup uint16

	for _, s := range c.streams {
		for _, m := range handshakeMessages(handshakeBytes(s.assemble())) {
			switch m.typ {
			case 1:
				if ch == nil {
					ch = parseClientHello(m.body)
					clientStream = s
				}
			case 2:
				if sh == nil {
					sh = parseServerHello(m.body)
					serverStream = s
				}
			case 11:
				if cert == nil {
					cert = parseCertificateMessage(m.body)
				}
			case 12: // ServerKeyExchange (TLS 1.2, ECDHE): curve type 3 = named curve
				if len(m.body) >= 3 && m.body[0] == 3 {
					skeGroup = binary.BigEndian.Uint16(m.body[1:3])
				}
			}
		}
	}
	if ch == nil || sh == nil || serverStream == nil || clientStream == nil {
		return nil
	}

	host := ch.sni
	if host == "" {
		host = serverStream.src
	}
	target := fmt.Sprintf("tls://%s:%d", host, serverStream.srcPort)
	version := versionName(sh.negotiated)
	suite := cipherName(sh.cipher)

	var findings []Finding

	// protocol version
	if sh.negotiated < 0x0303 {
		findings = append(findings, Finding{File: target, Algorithm: version, Risk: "HIGH",
			Reason: "Outdated protocol " + version, SNI: ch.sni})
	} else {
		findings = append(findings, Finding{File: target, Algorithm: version, Risk: "LOW",
			Reason: "Negotiated " + version, SNI: ch.sni})
	}

	// cipher suite
	risk := "LOW"
	if weakCipher(suite) {
		risk = "HIGH"
	}
	findings = append(findings, Finding{File: target, Algorithm: cipherAlgorithm(suite), Risk: risk,
		Reason: "Cipher suite " + suite, CipherSuite: suite})

	// key exchange
	if strings.HasPrefix(suite, "TLS_RSA_WITH_") {
		findings = append(findings, Finding{File: target, Algorithm: "RSA", Risk: "HIGH",
			Reason: "Static RSA key exchange: no forward secrecy and quantum-vulnerable"})
	}
	group := sh.group
	if group == 0 {
		group = skeGroup
	}
	if group != 0 {
		name := groupName(group)
		if isHybridPQC(group) {
			findings = append(findings, Finding{File: target, Algorithm: name, Risk: "LOW",
				Reason: "Hybrid post-quantum key exchange negotiated (" + name + ")"})
		} else {
			findings = append(findings, Finding{File: target, Algorithm: "ECDH", Risk: "MEDIUM",
				Reason: "Key exchange uses " + name + " (classical), quantum-vulnerable (Harvest Now, Decrypt Later)"})
		}
	}

	// certificate (only visible in TLS 1.2 and older: TLS 1.3 encrypts it)
	if cert != nil {
		expired := cert.expired
		extra := Finding{File: target, KeySize: cert.keySize, Subject: cert.subject,
			Issuer: cert.issuer, Expires: cert.expires, Expired: &expired}
		switch {
		case cert.keyAlgo == "RSA" && cert.keySize < 2048:
			extra.Algorithm, extra.Risk = "RSA", "HIGH"
			extra.Reason = fmt.Sprintf("Certificate uses RSA-%d, too short and quantum-vulnerable", cert.keySize)
		case cert.keyAlgo == "RSA" || cert.keyAlgo == "ECC":
			extra.Algorithm, extra.Risk = cert.keyAlgo, "MEDIUM"
			extra.Reason = fmt.Sprintf("Certificate uses %s-%d, quantum-vulnerable (Shor's algorithm)", cert.keyAlgo, cert.keySize)
		default:
			extra.Algorithm, extra.Risk = cert.keyAlgo, "MEDIUM"
			extra.Reason = "Certificate uses an unrecognised key type"
		}
		findings = append(findings, extra)

		if cert.sigHash != "" {
			risk := "LOW"
			if cert.sigHash == "MD5" || cert.sigHash == "SHA-1" {
				risk = "HIGH"
			}
			findings = append(findings, Finding{File: target, Algorithm: cert.sigHash, Risk: risk,
				Reason: "Certificate signed with " + cert.sigHash})
		}
		for i, ca := range cert.chain {
			caExpired := ca.expired
			f := Finding{File: target, Algorithm: ca.keyAlgo, Risk: "MEDIUM", KeySize: ca.keySize,
				Subject: ca.subject, Issuer: ca.issuer, Expires: ca.expires, Expired: &caExpired, ChainPos: i + 1,
				Reason: fmt.Sprintf("Chain certificate %d uses %s-%d, quantum-vulnerable", i+1, ca.keyAlgo, ca.keySize)}
			if ca.keyAlgo == "RSA" && ca.keySize < 2048 {
				f.Risk = "HIGH"
				f.Reason = fmt.Sprintf("Chain certificate %d uses RSA-%d, too short and quantum-vulnerable", i+1, ca.keySize)
			}
			findings = append(findings, f)
			if ca.sigHash == "MD5" || ca.sigHash == "SHA-1" {
				findings = append(findings, Finding{File: target, Algorithm: ca.sigHash, Risk: "HIGH",
					Reason: fmt.Sprintf("Chain certificate %d is signed with %s", i+1, ca.sigHash)})
			}
		}
	}
	return findings
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: tls-fingerprinter-go capture.pcap [capture2.pcapng ...]")
		os.Exit(1)
	}

	all := []Finding{}
	for _, path := range os.Args[1:] {
		packets, err := readCapture(path)
		if err != nil {
			fmt.Printf("Could not read %s: %v\n", path, err)
			continue
		}
		handshakes := 0
		for _, c := range buildConnections(packets) {
			findings := analyse(c)
			if findings == nil {
				continue
			}
			handshakes++
			all = append(all, findings...)
			for _, f := range findings {
				fmt.Printf("[%s] %s  %s  %s\n", f.Risk, f.File, f.Algorithm, f.Reason)
				if f.Subject != "" {
					fmt.Printf("        certificate: %s  expires %s\n", f.Subject, f.Expires)
				}
			}
			fmt.Println()
		}
		fmt.Printf("%s: %d packets, %d TLS handshakes\n\n", path, len(packets), handshakes)
	}

	data, _ := json.MarshalIndent(all, "", "  ")
	if err := os.WriteFile("tls_findings_go.json", data, 0o644); err != nil {
		fmt.Println("could not write tls_findings_go.json:", err)
		os.Exit(1)
	}
	fmt.Printf("Total findings: %d (saved to tls_findings_go.json)\n", len(all))
}
