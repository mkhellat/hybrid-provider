# Post-Quantum and Classical Combiners in hybrid-provider

Texinfo source for the technical report *Post-Quantum and Classical Combiners in hybrid-provider*.

Tracking issue: https://github.com/mkhellat/hybrid-provider/issues/9

## Build

Requires GNU Texinfo (`makeinfo`). PDF also needs `texi2pdf`.

```bash
make
make pdf
```

`make` builds Info and HTML into `build/`. HTML math uses MathJax.

## Checks

```bash
python3 check_citations.py
python3 check_cite_dedupe.py
python3 check_source_links.py
```
