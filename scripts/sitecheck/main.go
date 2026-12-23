// Command sitecheck checks a built docs site against the llms.txt proposal
// and for broken internal links. Run it from the repository root:
//
//	go run ./scripts/sitecheck site/public /aegis/
package main

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	title   = "# Aegis"
	baseURL = "Base URL: https://kauricre.github.io/aegis/"
)

var (
	dateRE = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}`)
	// itemRE matches a file list item of llms.txt and captures its URL and
	// what follows the link.
	itemRE = regexp.MustCompile(`^- \[[^\]]*\]\(([^)]*)\)(.*)$`)
	// mdLinkRE captures the target of an inline Markdown link.
	mdLinkRE = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	fenceRE  = regexp.MustCompile("(?ms)^```.*?^```$")
	linkRE   = regexp.MustCompile(`(?i)<link\b[^>]*>`)
	anchorRE = regexp.MustCompile(`(?i)<a\b[^>]*>`)
	// attrRE captures an attribute name and its value, which minified HTML
	// leaves unquoted where it can.
	attrRE = regexp.MustCompile(`([a-zA-Z-]+)=(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run ./scripts/sitecheck <public dir> <base path>")
		os.Exit(2)
	}
	violations := check(os.Args[1], os.Args[2])
	for _, v := range violations {
		fmt.Fprintln(os.Stderr, v)
	}
	if len(violations) > 0 {
		os.Exit(1)
	}
}

// check returns what is wrong with the site built in root, which is served
// under basePath. Each violation is "<file>: <message>" with the file's path
// relative to root.
func check(root, basePath string) []string {
	c := checker{root: root, basePath: basePath}
	c.llms()
	fs.WalkDir(os.DirFS(root), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			c.add(name, err.Error())
			return nil
		}
		switch path.Base(name) {
		case "index.html":
			c.html(name)
		case "index.md":
			c.markdown(name)
		}
		return nil
	})
	slices.Sort(c.violations)
	return c.violations
}

type checker struct {
	root, basePath string
	violations     []string
	// listed holds the files llms.txt links to. It is nil without an llms.txt.
	listed map[string]bool
}

func (c *checker) add(name, message string) {
	c.violations = append(c.violations, name+": "+message)
}

func (c *checker) read(name string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(name)))
	return string(b), err == nil
}

func (c *checker) isFile(name string) bool {
	info, err := os.Stat(filepath.Join(c.root, filepath.FromSlash(name)))
	return err == nil && info.Mode().IsRegular()
}

func (c *checker) llms() {
	const name = "llms.txt"
	text, ok := c.read(name)
	if !ok {
		c.add(name, "missing")
		return
	}
	c.listed = map[string]bool{}
	lines := strings.Split(text, "\n")
	if lines[0] != title {
		c.add(name, `first line is not "`+title+`"`)
	}
	summary := false
	for _, line := range lines {
		if strings.HasPrefix(line, "## ") {
			break
		}
		if strings.HasPrefix(line, "> ") {
			summary = true
		}
	}
	if !summary {
		c.add(name, "no blockquote summary")
	}
	if !slices.Contains(lines, baseURL) {
		c.add(name, "no Base URL line")
	}
	if dateRE.MatchString(text) {
		c.add(name, "contains a date")
	}
	for _, line := range lines {
		m := itemRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		target, rest := m[1], m[2]
		if notes, ok := strings.CutPrefix(rest, ": "); !ok || strings.TrimSpace(notes) == "" {
			c.add(name, target+" has no notes")
		}
		if isExternal(target) {
			continue
		}
		file, _, _ := strings.Cut(target, "#")
		c.listed[path.Clean(file)] = true
		c.markdownTarget(name, ".", target, "")
	}
}

// markdownTarget reports a relative link from a file in dir that is not an
// existing Markdown file.
func (c *checker) markdownTarget(name, dir, target, prefix string) {
	file, _, _ := strings.Cut(target, "#")
	resolved := path.Join(dir, file)
	switch {
	case !strings.HasSuffix(file, ".md"):
		c.add(name, prefix+target+" is not a Markdown file")
	case !c.isFile(resolved):
		c.add(name, prefix+target+" does not exist")
	}
}

func (c *checker) markdown(name string) {
	// A docs page that llms.txt leaves out is one an agent never finds.
	if path.Dir(path.Dir(name)) == "docs" && c.listed != nil && !c.listed[name] {
		c.add("llms.txt", name+" is not listed")
	}
	text, _ := c.read(name)
	for _, m := range mdLinkRE.FindAllStringSubmatch(fenceRE.ReplaceAllString(text, ""), -1) {
		target := m[1]
		if isExternal(target) || strings.HasPrefix(target, "#") {
			continue
		}
		c.markdownTarget(name, path.Dir(name), target, "link ")
	}
}

func (c *checker) html(name string) {
	dir := path.Dir(name)
	if !c.isFile(path.Join(dir, "index.md")) {
		c.add(name, "no index.md")
	}
	text, _ := c.read(name)

	var alternate, describedby string
	for _, tag := range linkRE.FindAllString(text, -1) {
		a := attrs(tag)
		switch {
		case a["rel"] == "alternate" && a["type"] == "text/markdown":
			alternate = a["href"]
		case a["rel"] == "describedby":
			describedby = a["href"]
		}
	}
	if alternate == "" {
		c.add(name, "no alternate link")
	} else if target, ok := c.resolve(dir, alternate); !ok || !c.isFile(target) {
		c.add(name, "alternate target "+alternate+" does not exist")
	}
	if describedby == "" {
		c.add(name, "no describedby link")
	} else if target, ok := c.resolve(dir, describedby); !ok || target != "llms.txt" {
		c.add(name, "describedby target "+describedby+" is not llms.txt")
	}

	for _, tag := range anchorRE.FindAllString(text, -1) {
		href := attrs(tag)["href"]
		if href == "" || isExternal(href) || strings.HasPrefix(href, "#") {
			continue
		}
		target, ok := c.resolve(dir, href)
		if ok && !c.isFile(target) {
			target = path.Join(target, "index.html")
		}
		if !ok || !c.isFile(target) {
			c.add(name, "broken link "+href)
			continue
		}
		_, fragment, _ := strings.Cut(href, "#")
		if id, err := url.PathUnescape(fragment); err == nil {
			fragment = id
		}
		if fragment != "" && !c.hasID(target, fragment) {
			c.add(name, "no anchor "+fragment+" in "+target)
		}
	}
}

// resolve maps an internal href found in a page in dir to a path relative to
// root. It reports false for an href that points outside the site.
func (c *checker) resolve(dir, href string) (string, bool) {
	href, _, _ = strings.Cut(href, "#")
	href, _, _ = strings.Cut(href, "?")
	var resolved string
	if rest, ok := strings.CutPrefix(href, c.basePath); ok {
		resolved = path.Clean(rest)
	} else if strings.HasPrefix(href, "/") {
		return "", false
	} else {
		resolved = path.Join(dir, href)
	}
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return "", false
	}
	return resolved, true
}

func (c *checker) hasID(name, id string) bool {
	text, _ := c.read(name)
	for _, m := range attrRE.FindAllStringSubmatch(text, -1) {
		if strings.EqualFold(m[1], "id") && m[2]+m[3]+m[4] == id {
			return true
		}
	}
	return false
}

func attrs(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRE.FindAllStringSubmatch(tag, -1) {
		out[strings.ToLower(m[1])] = m[2] + m[3] + m[4]
	}
	return out
}

// isExternal reports whether a link target names another site or is not a
// page at all, such as a mailto link.
func isExternal(target string) bool {
	if strings.HasPrefix(target, "//") {
		return true
	}
	u, err := url.Parse(target)
	return err == nil && u.Scheme != ""
}
