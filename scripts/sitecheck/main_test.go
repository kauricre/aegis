package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const validLLMS = `# Aegis

> Summary.

Base URL: https://kauricre.github.io/aegis/

## Get started

- [Install](docs/install/index.md): Build it.
`

func htmlPage(links, body string) string {
	return "<html><head>" + links + "</head><body>" + body + "</body></html>"
}

func pageLinks(alternate string) string {
	return `<link rel="alternate" type="text/markdown" href="` + alternate + `">` +
		`<link rel="describedby" href="/aegis/llms.txt">`
}

func validSite() map[string]string {
	return map[string]string{
		"llms.txt": validLLMS,
		"index.html": htmlPage(pageLinks("/aegis/index.md"),
			`<a href="/aegis/docs/install/#build">Install</a><a href="https://example.com/x/">Out</a><a href="#top">Top</a>`),
		"index.md": "# Aegis\n\n[Install](docs/install/index.md#build) and [out](https://example.com/x/).\n",
		"docs/install/index.html": htmlPage(pageLinks("/aegis/docs/install/index.md"),
			`<h2 id="build">Build</h2><a href="../../">Home</a>`),
		"docs/install/index.md": "# Install\n\n[Home](../../index.md) and [here](#build).\n",
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(site map[string]string)
		want   []string
	}{
		{"valid site", func(map[string]string) {}, nil},
		{
			"llms.txt missing",
			func(s map[string]string) { delete(s, "llms.txt") },
			[]string{"llms.txt: missing"},
		},
		{
			"llms.txt has another title",
			func(s map[string]string) { s["llms.txt"] = strings.Replace(validLLMS, "# Aegis", "# Other", 1) },
			[]string{`llms.txt: first line is not "# Aegis"`},
		},
		{
			"llms.txt has no blockquote",
			func(s map[string]string) { s["llms.txt"] = strings.Replace(validLLMS, "> Summary.\n", "", 1) },
			[]string{"llms.txt: no blockquote summary"},
		},
		{
			"llms.txt has no Base URL",
			func(s map[string]string) {
				s["llms.txt"] = strings.Replace(validLLMS, "Base URL: https://kauricre.github.io/aegis/\n", "", 1)
			},
			[]string{"llms.txt: no Base URL line"},
		},
		{
			"llms.txt has a date",
			func(s map[string]string) { s["llms.txt"] = validLLMS + "\nGenerated on 2026-12-23\n" },
			[]string{"llms.txt: contains a date"},
		},
		{
			"llms.txt links to an HTML page",
			func(s map[string]string) {
				s["llms.txt"] = strings.Replace(validLLMS, "docs/install/index.md", "docs/install/", 1)
			},
			[]string{
				"llms.txt: docs/install/ is not a Markdown file",
				"llms.txt: docs/install/index.md is not listed",
			},
		},
		{
			"llms.txt links to a missing file",
			func(s map[string]string) {
				s["llms.txt"] = strings.Replace(validLLMS, "docs/install/index.md", "docs/nope/index.md", 1)
			},
			[]string{
				"llms.txt: docs/install/index.md is not listed",
				"llms.txt: docs/nope/index.md does not exist",
			},
		},
		{
			"llms.txt link has no notes",
			func(s map[string]string) { s["llms.txt"] = strings.Replace(validLLMS, ": Build it.", "", 1) },
			[]string{"llms.txt: docs/install/index.md has no notes"},
		},
		{
			"llms.txt external link is not checked on disk",
			func(s map[string]string) {
				s["llms.txt"] = validLLMS + "- [Draft](https://example.com/draft/): The draft.\n"
			},
			nil,
		},
		{
			"docs page is not listed in llms.txt",
			func(s map[string]string) {
				s["docs/modes/index.html"] = htmlPage(pageLinks("/aegis/docs/modes/index.md"), "")
				s["docs/modes/index.md"] = "# Modes\n"
			},
			[]string{"llms.txt: docs/modes/index.md is not listed"},
		},
		{
			"page has no Markdown twin",
			func(s map[string]string) { s["extra/index.html"] = htmlPage(pageLinks("/aegis/index.md"), "") },
			[]string{"extra/index.html: no index.md"},
		},
		{
			"page has no alternate link",
			func(s map[string]string) {
				s["index.html"] = htmlPage(`<link rel="describedby" href="/aegis/llms.txt">`, "")
			},
			[]string{"index.html: no alternate link"},
		},
		{
			"alternate link without the Markdown type does not count",
			func(s map[string]string) {
				s["index.html"] = htmlPage(`<link rel="alternate" type="application/rss+xml" href="/aegis/index.md">`+
					`<link rel="describedby" href="/aegis/llms.txt">`, "")
			},
			[]string{"index.html: no alternate link"},
		},
		{
			"alternate target is missing",
			func(s map[string]string) { s["index.html"] = htmlPage(pageLinks("/aegis/nope.md"), "") },
			[]string{"index.html: alternate target /aegis/nope.md does not exist"},
		},
		{
			"page has no describedby link",
			func(s map[string]string) {
				s["index.html"] = htmlPage(`<link rel="alternate" type="text/markdown" href="/aegis/index.md">`, "")
			},
			[]string{"index.html: no describedby link"},
		},
		{
			"describedby points elsewhere",
			func(s map[string]string) {
				s["index.html"] = htmlPage(`<link rel="alternate" type="text/markdown" href="/aegis/index.md">`+
					`<link rel="describedby" href="/aegis/docs/llms.txt">`, "")
			},
			[]string{"index.html: describedby target /aegis/docs/llms.txt is not llms.txt"},
		},
		{
			"broken page link",
			func(s map[string]string) {
				s["index.html"] = htmlPage(pageLinks("/aegis/index.md"), `<a href="/aegis/docs/nope/">x</a>`)
			},
			[]string{"index.html: broken link /aegis/docs/nope/"},
		},
		{
			"link without the base path",
			func(s map[string]string) {
				s["index.html"] = htmlPage(pageLinks("/aegis/index.md"), `<a href="/docs/install/">x</a>`)
			},
			[]string{"index.html: broken link /docs/install/"},
		},
		{
			"relative link that leaves the site",
			func(s map[string]string) {
				s["index.html"] = htmlPage(pageLinks("/aegis/index.md"), `<a href="../other/">x</a>`)
			},
			[]string{"index.html: broken link ../other/"},
		},
		{
			"missing anchor",
			func(s map[string]string) {
				s["index.html"] = htmlPage(pageLinks("/aegis/index.md"), `<a href="/aegis/docs/install/#nope">x</a>`)
			},
			[]string{"index.html: no anchor nope in docs/install/index.html"},
		},
		{
			"link attributes in another order",
			func(s map[string]string) {
				s["index.html"] = htmlPage(`<link href="/aegis/index.md" type="text/markdown" rel="alternate">`+
					`<link href="/aegis/llms.txt" rel="describedby">`, "")
			},
			nil,
		},
		{
			"unquoted attribute values",
			func(s map[string]string) {
				s["index.html"] = htmlPage(`<link rel=alternate type=text/markdown href=/aegis/index.md>`+
					`<link rel=describedby href=/aegis/llms.txt>`, `<a href=/aegis/docs/install/#build>x</a>`)
				s["docs/install/index.html"] = htmlPage(pageLinks("/aegis/docs/install/index.md"), `<h2 id=build>Build</h2>`)
			},
			nil,
		},
		{
			"twin links to an HTML page",
			func(s map[string]string) { s["docs/install/index.md"] = "# Install\n\n[Home](../../)\n" },
			[]string{"docs/install/index.md: link ../../ is not a Markdown file"},
		},
		{
			"twin links to a missing file",
			func(s map[string]string) { s["docs/install/index.md"] = "# Install\n\n[Modes](../modes/index.md)\n" },
			[]string{"docs/install/index.md: link ../modes/index.md does not exist"},
		},
		{
			"twin link inside a code block is not a link",
			func(s map[string]string) {
				s["docs/install/index.md"] = "# Install\n\n```go\nx := a[i](../nope/)\n```\n"
			},
			nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			site := validSite()
			tt.mutate(site)
			root := t.TempDir()
			for name, content := range site {
				path := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			got := check(root, "/aegis/")
			if !slices.Equal(got, tt.want) {
				t.Errorf("check() = %q, want %q", got, tt.want)
			}
		})
	}
}
