{{- /* A link to another page of the site gains index.md, so a reader of the Markdown stays in Markdown. */ -}}
{{- .Title | printf "# %s" }}
{{ .RawContent | replaceRE `\]\(([^):#\s]*/)(#[^)\s]*)?\)` "](${1}index.md${2})" }}
{{ range .RegularPages.ByWeight }}
- [{{ .Title }}]({{ path.Base .RelPermalink }}/index.md): {{ .Description }}
{{- end }}
