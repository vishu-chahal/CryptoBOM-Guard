package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The remediation bot reads the quantum risk report, patches the TLS configuration of every
// risky service so that it uses hybrid X25519+ML-KEM-768 key exchange, and opens a GitHub
// pull request for each change. It never pushes to the base branch and never prints the token.

// ---------------------------------------------------------------------------
// Input files
// ---------------------------------------------------------------------------

type finding struct {
	Algorithm      string  `json:"algorithm"`
	Class          string  `json:"class"`
	Score          float64 `json:"score"`
	Recommendation string  `json:"recommendation"`
}

type assetRow struct {
	Asset     string    `json:"asset"`
	Tier      int       `json:"tier"`
	Retention float64   `json:"retention_years"`
	Score     float64   `json:"score"`
	Rating    string    `json:"rating"`
	Findings  []finding `json:"findings"`
}

type report struct {
	Assets []assetRow `json:"assets"`
}

type service struct {
	Asset string `json:"asset"`
	Path  string `json:"path"`
}

func loadJSON(path string, out interface{}) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// ---------------------------------------------------------------------------
// Patching an nginx configuration
// ---------------------------------------------------------------------------

type directive struct {
	name  string
	value string
}

// The settings every patched service gets. TLS 1.0 and 1.1 are removed, the hybrid
// post-quantum group goes first, and the classical groups stay as a fallback.
var wanted = []directive{
	{"ssl_protocols", "TLSv1.2 TLSv1.3"},
	{"ssl_ciphers", "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"},
	{"ssl_ecdh_curve", "X25519MLKEM768:X25519:prime256v1:secp384r1"},
}

type change struct {
	Line int // 1-based line number in the new file
	Old  string
	New  string
}

func indentOf(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// directiveValue returns the value of "name value;" or false if the line is another directive.
func directiveValue(line, name string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, name) {
		return "", false
	}
	rest := trimmed[len(name):]
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}
	if i := strings.Index(rest, "#"); i >= 0 {
		rest = rest[:i]
	}
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), ";")), true
}

// patchNginx returns the new file text and the list of changes. It is idempotent: a file that
// already has the wanted settings comes back unchanged with no changes.
func patchNginx(content string) (string, []change) {
	lines := strings.Split(content, "\n")
	var changes []change

	for _, d := range wanted {
		found := false
		for i, line := range lines {
			value, ok := directiveValue(line, d.name)
			if !ok {
				continue
			}
			found = true
			if value != d.value {
				updated := indentOf(line) + d.name + " " + d.value + ";"
				changes = append(changes, change{Line: i + 1, Old: line, New: updated})
				lines[i] = updated
			}
			break
		}
		if found {
			continue
		}

		// the directive is missing: insert it after the certificate lines (or the server line)
		anchor := -1
		for i, line := range lines {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "ssl_certificate") {
				anchor = i
			}
		}
		if anchor < 0 {
			for i, line := range lines {
				if strings.Contains(line, "server") && strings.Contains(line, "{") {
					anchor = i
					break
				}
			}
		}
		if anchor < 0 {
			continue
		}
		indent := indentOf(lines[anchor])
		if strings.Contains(lines[anchor], "{") {
			indent += "    "
		}
		inserted := indent + d.name + " " + d.value + ";"
		lines = append(lines[:anchor+1], append([]string{inserted}, lines[anchor+1:]...)...)
		changes = append(changes, change{Line: anchor + 2, New: inserted})
	}
	return strings.Join(lines, "\n"), changes
}

// ---------------------------------------------------------------------------
// The pull request text
// ---------------------------------------------------------------------------

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slug(text string) string {
	return strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(text), "-"), "-")
}

func pullRequestBody(row assetRow, path string, changes []change) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Why\n\nCryptoBOM-Guard found weak or quantum-vulnerable cryptography on **%s** ", row.Asset)
	fmt.Fprintf(&b, "(quantum risk score **%.1f / 100**, rated **%s**). ", row.Score, row.Rating)
	fmt.Fprintf(&b, "It protects data that is kept for %.0f years, so it is exposed to Harvest Now, Decrypt Later attacks.\n\n", row.Retention)

	b.WriteString("## Findings\n\n| Algorithm | Class | Score | Recommendation |\n|---|---|---|---|\n")
	findings := append([]finding(nil), row.Findings...)
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Score > findings[j].Score })
	if len(findings) > 5 {
		findings = findings[:5]
	}
	for _, f := range findings {
		fmt.Fprintf(&b, "| %s | %s | %.1f | %s |\n", f.Algorithm, f.Class, f.Score, f.Recommendation)
	}

	fmt.Fprintf(&b, "\n## Changes in `%s`\n\n", path)
	for _, c := range changes {
		if c.Old == "" {
			fmt.Fprintf(&b, "- added `%s`\n", strings.TrimSpace(c.New))
		} else {
			fmt.Fprintf(&b, "- changed `%s` to `%s`\n", strings.TrimSpace(c.Old), strings.TrimSpace(c.New))
		}
	}

	b.WriteString("\n## Before you merge\n\n")
	b.WriteString("- The hybrid group `X25519MLKEM768` needs nginx built with **OpenSSL 3.5 or later**. Check with `nginx -V`. With an older OpenSSL, nginx refuses to start, so run `nginx -t` first.\n")
	b.WriteString("- Hybrid key exchange only applies to TLS 1.3. TLS 1.2 clients keep using classical key exchange, and X25519 stays as a fallback for clients without ML-KEM.\n")
	b.WriteString("- TLS 1.0 and 1.1 are no longer offered. Check that no old client depends on them.\n")
	b.WriteString("- Rollback: revert this pull request.\n\n")
	b.WriteString("_Opened automatically by the CryptoBOM-Guard remediation bot. A person must review and merge it._\n")
	return b.String()
}

// ---------------------------------------------------------------------------
// GitHub REST API
// ---------------------------------------------------------------------------

type github struct {
	api    string
	repo   string
	token  string
	client *http.Client
}

func (g *github) call(method, path string, body interface{}, out interface{}) error {
	var reader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequest(method, g.api+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+g.token)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	request.Header.Set("User-Agent", "cryptobom-guard-remediation-bot")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := g.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	if response.StatusCode >= 300 {
		message := string(data)
		if len(message) > 300 {
			message = message[:300]
		}
		return fmt.Errorf("GitHub answered %d for %s %s: %s", response.StatusCode, method, path, message)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (g *github) branchSHA(branch string) (string, error) {
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	err := g.call("GET", "/repos/"+g.repo+"/git/ref/heads/"+branch, nil, &ref)
	return ref.Object.SHA, err
}

func (g *github) createBranch(name, sha string) error {
	return g.call("POST", "/repos/"+g.repo+"/git/refs",
		map[string]string{"ref": "refs/heads/" + name, "sha": sha}, nil)
}

func (g *github) readFile(path, ref string) (string, string, error) {
	var file struct {
		SHA     string `json:"sha"`
		Content string `json:"content"`
	}
	err := g.call("GET", "/repos/"+g.repo+"/contents/"+path+"?ref="+url.QueryEscape(ref), nil, &file)
	if err != nil {
		return "", "", err
	}
	data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(file.Content, "\n", ""))
	return string(data), file.SHA, err
}

func (g *github) writeFile(path, branch, fileSHA, message, content string) error {
	return g.call("PUT", "/repos/"+g.repo+"/contents/"+path, map[string]string{
		"message": message,
		"content": base64.StdEncoding.EncodeToString([]byte(content)),
		"sha":     fileSHA,
		"branch":  branch,
	}, nil)
}

func (g *github) openPullRequest(title, head, base, body string) (string, error) {
	var pr struct {
		URL string `json:"html_url"`
	}
	err := g.call("POST", "/repos/"+g.repo+"/pulls",
		map[string]string{"title": title, "head": head, "base": base, "body": body}, &pr)
	return pr.URL, err
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	reportPath := flag.String("report", "risk_report.json", "risk report from risk-scorer-rs")
	servicesPath := flag.String("services", "", "JSON list that maps an asset name to its config file path")
	repo := flag.String("repo", "", "GitHub repository as owner/name")
	base := flag.String("base", "main", "branch the pull requests are opened against")
	minScore := flag.Float64("min-score", 25, "only fix assets whose risk score is at least this")
	dryRun := flag.Bool("dry-run", false, "do not call GitHub, read the files from -local-dir and print the changes")
	localDir := flag.String("local-dir", ".", "with -dry-run: folder that holds the config files")
	api := flag.String("api", "https://api.github.com", "GitHub API address")
	tokenEnv := flag.String("token-env", "GITHUB_TOKEN", "name of the environment variable that holds the token")
	flag.Parse()

	if *servicesPath == "" {
		fmt.Println("Missing -services. Example: -services mock-repo/remediation/services.json")
		os.Exit(1)
	}
	var rep report
	if err := loadJSON(*reportPath, &rep); err != nil {
		fmt.Println("Could not read the risk report:", err)
		os.Exit(1)
	}
	var services []service
	if err := loadJSON(*servicesPath, &services); err != nil {
		fmt.Println("Could not read the services file:", err)
		os.Exit(1)
	}

	var gh *github
	if !*dryRun {
		token := os.Getenv(*tokenEnv)
		if token == "" || *repo == "" {
			fmt.Printf("Set the %s environment variable and pass -repo owner/name, or use -dry-run.\n", *tokenEnv)
			os.Exit(1)
		}
		gh = &github{api: strings.TrimRight(*api, "/"), repo: *repo, token: token,
			client: &http.Client{Timeout: 30 * time.Second}}
	}

	opened, skipped, failed := 0, 0, 0
	for _, svc := range services {
		var row *assetRow
		for i := range rep.Assets {
			if rep.Assets[i].Asset == svc.Asset {
				row = &rep.Assets[i]
			}
		}
		if row == nil {
			fmt.Printf("SKIP  %s: not in the risk report\n", svc.Asset)
			skipped++
			continue
		}
		if row.Score < *minScore {
			fmt.Printf("SKIP  %s: risk score %.1f is below %.1f\n", svc.Asset, row.Score, *minScore)
			skipped++
			continue
		}

		var content, fileSHA string
		var err error
		if *dryRun {
			var data []byte
			data, err = os.ReadFile(filepath.Join(*localDir, filepath.FromSlash(svc.Path)))
			content = string(data)
		} else {
			content, fileSHA, err = gh.readFile(svc.Path, *base)
		}
		if err != nil {
			fmt.Printf("FAIL  %s: could not read %s: %v\n", svc.Asset, svc.Path, err)
			failed++
			continue
		}

		patched, changes := patchNginx(content)
		if len(changes) == 0 {
			fmt.Printf("SKIP  %s: %s already has the hybrid settings\n", svc.Asset, svc.Path)
			skipped++
			continue
		}

		title := fmt.Sprintf("Enable hybrid post-quantum TLS (X25519MLKEM768) for %s", svc.Asset)
		body := pullRequestBody(*row, svc.Path, changes)
		branch := fmt.Sprintf("cryptobom/pqc-hybrid-%s-%s", slug(svc.Asset), time.Now().UTC().Format("20060102-150405"))

		if *dryRun {
			fmt.Printf("DRY RUN  %s (score %.1f, %s)\n  file: %s\n  branch: %s\n  title: %s\n", svc.Asset, row.Score, row.Rating, svc.Path, branch, title)
			for _, c := range changes {
				if c.Old != "" {
					fmt.Printf("  - %s\n", strings.TrimSpace(c.Old))
				}
				fmt.Printf("  + %s\n", strings.TrimSpace(c.New))
			}
			fmt.Println("  pull request text:")
			for _, line := range strings.Split(body, "\n") {
				fmt.Println("  | " + line)
			}
			fmt.Println()
			opened++
			continue
		}

		sha, err := gh.branchSHA(*base)
		if err == nil {
			err = gh.createBranch(branch, sha)
		}
		if err == nil {
			err = gh.writeFile(svc.Path, branch, fileSHA, "Enable hybrid post-quantum TLS for "+svc.Asset, patched)
		}
		var prURL string
		if err == nil {
			prURL, err = gh.openPullRequest(title, branch, *base, body)
		}
		if err != nil {
			fmt.Printf("FAIL  %s: %v\n", svc.Asset, err)
			failed++
			continue
		}
		fmt.Printf("PR    %s: %s\n", svc.Asset, prURL)
		opened++
	}

	fmt.Printf("\nDone: %d pull request(s) %s, %d skipped, %d failed.\n", opened,
		map[bool]string{true: "prepared (dry run)", false: "opened"}[*dryRun], skipped, failed)
	if failed > 0 {
		os.Exit(1)
	}
}
