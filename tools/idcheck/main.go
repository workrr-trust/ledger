// idcheck — classify every certificate Sigstore's Fulcio issued under workrr's
// signer identity, as found by rekor-monitor's ct_monitor in the CT log.
//
// A certificate is EXPECTED only if its SAN is one of workrr's signing workflows
//
//	https://github.com/workrr-trust/certify/.github/workflows/certify.yml@refs/tags/<tag>
//	https://github.com/workrr-trust/certify/.github/workflows/scan.yml@refs/tags/<tag>   (public scans)
//
// for a released tag, AND its Build Signer Digest (OID 1.3.6.1.4.1.57264.1.10) is
// that tag's SHA. For an annotated tag GitHub records the tag OBJECT's SHA (not the
// commit it points to), so both are accepted. Anything else — a branch ref, an unknown tag, a
// mismatched commit — is UNEXPECTED: possible forge compromise or a forged certificate.
//
//	idcheck -scan 414771731:414778236 -tags tags.txt -out identities/2026-10.jsonl
//	idcheck -cert leaf.der -tags tags.txt   # classify one cert (testing)
//
//	idcheck -state scan.json -to 499549662 -budget 8m -tags tags.txt -out identities/2026-12.jsonl
//
// idcheck reads EVERY CT entry in its range, looping until each index is read.
// (rekor-monitor's ct_monitor verifies the log's signed tree head and consistency; its own
// identity search reads only the first few hundred entries, so it isn't used.)
//
// -state keeps the scan position separately from the verified tree head: "next" is the
// first entry not read yet, and "gaps" are older ranges still to be read. Each run reads
// the new entries [next, -to) first, then spends what is left of -budget on the gaps. The
// position only ever moves past entries that were read, so a run that is rate-limited or
// out of time saves what it finished and the next one resumes there.
//
// tags.txt has "<tag> <sha> [<sha>…]" per line: the tag object SHA and/or the commit it
// points to. Exit status: 2, at least one UNEXPECTED certificate was found; 3, new entries
// are still unread (with -state, what was read is saved); 1, anything else went wrong and
// nothing was saved.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/asn1"
	"github.com/google/certificate-transparency-go/x509"
)

// The workflows that sign workrr certificates: certify.yml (called from a maintainer's
// repo) and scan.yml (public scans run in workrr-trust/certify).
var signerWorkflows = []string{"certify.yml", "scan.yml"}

const workflowBase = "github.com/workrr-trust/certify/.github/workflows/"

var (
	oidBuildSignerDigest = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 10}
	oidSourceRepoURI     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidRunInvocationURI  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 21}
	oidIssuerV2          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	tagRef               = regexp.MustCompile(`^refs/tags/(v\d+\.\d+\.\d+)$`)
)

type record struct {
	CTIndex      int64  `json:"ct_index,omitempty"`
	LoggedAt     string `json:"logged_at,omitempty"`
	SAN          string `json:"san"`
	Issuer       string `json:"issuer,omitempty"`
	SignerDigest string `json:"signer_digest,omitempty"`
	SourceRepo   string `json:"source_repo,omitempty"`
	Run          string `json:"run,omitempty"`
	Expected     bool   `json:"expected"`
	Reason       string `json:"reason"`
}

func main() {
	scanRange := flag.String("scan", "", "scan CT entries START:END (END exclusive)")
	statePath := flag.String("state", "", "resume from, and update, this scan position file")
	to := flag.Int64("to", 0, "with -state: the verified tree size to read up to")
	budget := flag.Duration("budget", 10*time.Minute, "stop reading after this long")
	rps := flag.Float64("rps", 10, "most get-entries requests per second")
	certPath := flag.String("cert", "", "classify a single DER or PEM certificate (testing)")
	tagsPath := flag.String("tags", "", `file with "<tag> <sha> [<sha>…]" lines for released certifier tags`)
	ctURL := flag.String("ct", "https://ctfe.sigstore.dev/2022", "CT log base URL")
	outPath := flag.String("out", "", "append one JSON line per certificate to this file")
	flag.Parse()

	tags, err := readTags(*tagsPath)
	check(err)

	r := newReader(*ctURL, *rps, time.Now().Add(*budget))
	var recs []record
	var st *state
	incomplete := false
	switch {
	case *certPath != "":
		raw, err := os.ReadFile(*certPath)
		check(err)
		cert, err := parseCert(raw)
		check(err)
		recs = append(recs, classify(cert, tags))
	case *scanRange != "":
		from, end, err := parseRange(*scanRange)
		check(err)
		done, hits, err := r.read(from, end)
		report("range", from, done, end, err)
		incomplete = done < end
		recs = records(hits, tags)
	case *statePath != "":
		st, err = readState(*statePath)
		check(err)
		hits, whole, err := st.advance(r, *to)
		check(err)
		incomplete = !whole
		recs = records(hits, tags)
	default:
		check(errors.New("need -state, -scan or -cert"))
	}

	unexpected := 0
	if *outPath != "" && len(recs) > 0 {
		var lines bytes.Buffer
		for _, rec := range recs {
			line, err := json.Marshal(rec)
			check(err)
			lines.Write(append(line, '\n'))
		}
		fh, err := os.OpenFile(*outPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		check(err)
		_, err = fh.Write(lines.Bytes())
		check(err)
		check(fh.Close())
	}
	for _, rec := range recs {
		if !rec.Expected {
			line, _ := json.Marshal(rec)
			fmt.Println(string(line))
			unexpected++
		}
	}
	// The position moves only after everything found on the way is written out.
	if st != nil {
		check(st.write(*statePath))
	}
	fmt.Printf("idcheck: %d certificate(s), %d unexpected\n", len(recs), unexpected)
	switch {
	case unexpected > 0:
		os.Exit(2)
	case incomplete:
		os.Exit(3)
	}
}

func records(hits []hit, tags map[string][]string) []record {
	var recs []record
	for _, h := range hits {
		if h.cert == nil {
			recs = append(recs, record{CTIndex: h.index, Reason: "entry mentions the certifier but could not be parsed"})
			continue
		}
		r := classify(h.cert, tags)
		r.CTIndex, r.LoggedAt = h.index, h.ts
		recs = append(recs, r)
	}
	return recs
}

func classify(c *x509.Certificate, tags map[string][]string) record {
	r := record{
		Issuer:       ext(c, oidIssuerV2),
		SignerDigest: ext(c, oidBuildSignerDigest),
		SourceRepo:   ext(c, oidSourceRepoURI),
		Run:          ext(c, oidRunInvocationURI),
	}
	for _, u := range c.URIs {
		r.SAN = u.String()
	}
	prefix := ""
	for _, w := range signerWorkflows {
		if p := "https://" + workflowBase + w + "@"; strings.HasPrefix(r.SAN, p) {
			prefix = p
		}
	}
	switch {
	case prefix == "":
		r.Reason = "SAN is not a workrr certifier workflow"
	case r.Issuer != "" && r.Issuer != "https://token.actions.githubusercontent.com":
		r.Reason = "issuer is not GitHub Actions"
	default:
		ref := strings.TrimPrefix(r.SAN, prefix)
		m := tagRef.FindStringSubmatch(ref)
		switch {
		case m == nil:
			r.Reason = "signed from " + ref + ", not a release tag"
		case len(tags[m[1]]) == 0:
			r.Reason = "tag " + m[1] + " is not a released certifier tag"
		case !contains(tags[m[1]], r.SignerDigest):
			r.Reason = fmt.Sprintf("certifier SHA %s does not match tag %s (%s)", r.SignerDigest, m[1], strings.Join(tags[m[1]], ", "))
		default:
			r.Expected, r.Reason = true, "released tag "+m[1]+" at its tag SHA"
		}
	}
	return r
}

// Fulcio v2 extensions are DER-encoded UTF8Strings; the v1 issuer is raw bytes.
func ext(c *x509.Certificate, oid asn1.ObjectIdentifier) string {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			var s string
			if rest, err := asn1.Unmarshal(e.Value, &s); err == nil && len(rest) == 0 {
				return s
			}
			return string(e.Value)
		}
	}
	return ""
}

// Bytes every certificate issued to a certifier workflow contains (in its SAN).
var needles = func() [][]byte {
	var out [][]byte
	for _, w := range signerWorkflows {
		out = append(out, []byte(workflowBase+w+"@"))
	}
	return out
}()

func hasNeedle(b ...[]byte) bool {
	for _, x := range b {
		for _, n := range needles {
			if bytes.Contains(x, n) {
				return true
			}
		}
	}
	return false
}

type hit struct {
	index int64
	ts    string
	cert  *x509.Certificate
}

func parseRange(s string) (int64, int64, error) {
	a, b, ok := strings.Cut(s, ":")
	from, err1 := strconv.ParseInt(a, 10, 64)
	to, err2 := strconv.ParseInt(b, 10, 64)
	if !ok || err1 != nil || err2 != nil || from < 0 || to < from {
		return 0, 0, fmt.Errorf("bad -scan range %q", s)
	}
	return from, to, nil
}

func parseLeaf(idx int64, e *ct.LeafEntry) (hit, error) {
	entry, err := ct.LogEntryFromLeaf(idx, e)
	if entry == nil {
		return hit{}, err
	}
	ts := time.UnixMilli(int64(entry.Leaf.TimestampedEntry.Timestamp)).UTC().Format(time.RFC3339)
	switch {
	case entry.Precert != nil && entry.Precert.TBSCertificate != nil:
		return hit{idx, ts, entry.Precert.TBSCertificate}, nil
	case entry.X509Cert != nil:
		return hit{idx, ts, entry.X509Cert}, nil
	}
	return hit{}, fmt.Errorf("no certificate (%v)", err)
}

func parseCert(raw []byte) (*x509.Certificate, error) {
	s := string(raw)
	if strings.Contains(s, "-----BEGIN") {
		var b strings.Builder
		for _, l := range strings.Split(s, "\n") {
			if !strings.HasPrefix(l, "-----") {
				b.WriteString(strings.TrimSpace(l))
			}
		}
		der, err := base64.StdEncoding.DecodeString(b.String())
		if err != nil {
			return nil, err
		}
		raw = der
	}
	c, err := x509.ParseCertificate(raw)
	if c == nil {
		return nil, err
	}
	return c, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func readTags(path string) (map[string][]string, error) {
	tags := map[string][]string{}
	if path == "" {
		return tags, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(string(raw), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			tags[f[0]] = append(tags[f[0]], f[1:]...)
		}
	}
	return tags, nil
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "idcheck:", err)
		os.Exit(1)
	}
}
