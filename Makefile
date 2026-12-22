# Makefile for the Texinfo manual
#   Post-Quantum and Classical Combiners in hybrid-provider
#
# Follows GNU Coding Standards, Makefile Conventions:
#   https://www.gnu.org/prep/standards/html_node/Makefile-Conventions.html
# Standard user targets: all, install, install-info, install-html,
# install-pdf, install-dvi, install-ps, uninstall, clean, distclean,
# mostlyclean, maintainer-clean, info, html, pdf, dvi, ps, check.
# `help` is extra documentation of those targets (not a GNU standard name).
#
# Hosting (chosen 2026-12-21): orphan branches on mkhellat/hybrid-provider
#   manual-texi  source
#   manual-pdf   built PDF
# Release assets remain HTML + Info. Do not push until the fork ship
# order is followed: issue -> review -> PR -> review -> self-merge.

PACKAGE     = composites-scope
TEXI        = $(PACKAGE).texi
TEXI_SRCS   = $(TEXI) \
              chap-01-introduction.texi \
              chap-02-terms.texi \
              chap-03-why-combine.texi \
              chap-04-lamps-adds.texi \
              chap-05-instruments.texi \
              chap-06-questions.texi \
              chap-07-uniqueness.texi \
              chap-08-demand.texi \
              chap-09-comparison.texi \
              chap-10-risks.texi \
              chap-11-alternatives.texi \
              chap-12-limits.texi \
              chap-13-suggestion.texi \
              apx-a-math.texi \
              apx-b-probes.texi \
              apx-c-falsification.texi \
              refs-normative.texi \
              refs-informative.texi

MAKEINFO    ?= makeinfo
# GNU Texinfo: HTML math is only emphasized unless HTML_MATH is set.
# mathjax is the documented HTML renderer (needs JavaScript).
# Console Info cannot typeset TeX or show INFO_MATH_IMAGES.  After
# makeinfo, info_math_unicode.py rewrites Info math as readable text.
HTML_MATH   ?= mathjax
INFO_MATH_IMAGES ?= 0
INFO_MATH_CONVERTER = info_math_unicode.py
TEXI2DVI    ?= texi2dvi
TEXI2PDF    ?= texi2pdf
INSTALL     ?= install
INSTALL_DATA ?= $(INSTALL) -m 644
MKDIR_P     ?= mkdir -p

prefix      ?= /usr/local
datarootdir ?= $(prefix)/share
infodir     ?= $(datarootdir)/info
docdir      ?= $(datarootdir)/doc/$(PACKAGE)
htmldir     ?= $(docdir)/html
pdfdir      ?= $(docdir)/pdf
dvidir      ?= $(docdir)/dvi
psdir       ?= $(docdir)/ps

OUTDIR      ?= build
HTMLDIR     = $(OUTDIR)/html
INFODIR     = $(OUTDIR)/info
PDFDIR      = $(OUTDIR)/pdf
DVIDIR      = $(OUTDIR)/dvi
PSDIR       = $(OUTDIR)/ps

INFO_FILE   = $(INFODIR)/$(PACKAGE).info
HTML_FILE   = $(HTMLDIR)/$(PACKAGE).html
PDF_FILE    = $(PDFDIR)/$(PACKAGE).pdf
DVI_FILE    = $(DVIDIR)/$(PACKAGE).dvi
PS_FILE     = $(PSDIR)/$(PACKAGE).ps

.PHONY: all help info html pdf dvi ps \
        install install-info install-html install-pdf install-dvi install-ps \
        installdirs uninstall \
        clean mostlyclean distclean maintainer-clean check

# Default goal (GNU: `all` is the default).
.DEFAULT_GOAL := all

# This package is documentation. GNU `all` need not rebuild docs for a
# program; here the product is the manual, so `all` builds Info (GNU
# preferred format) and HTML (release reader format). PDF/DVI/PS are
# explicit.
all: info html

help:
	@echo "Usage: make [TARGET]"
	@echo
	@echo "Build (GNU standard documentation targets):"
	@echo "  all            Build Info and HTML (default)"
	@echo "  info           Build Info: $(INFO_FILE)"
	@echo "  html           Build HTML: $(HTML_FILE)"
	@echo "  pdf            Build PDF:  $(PDF_FILE)"
	@echo "  dvi            Build DVI:  $(DVI_FILE)"
	@echo "  ps             Build PS:   $(PS_FILE)"
	@echo "  check          Rebuild Info and HTML (same as all)"
	@echo
	@echo "Install (honours DESTDIR, prefix, infodir, htmldir, pdfdir):"
	@echo "  install        Install Info (GNU prefers Info)"
	@echo "  install-info   Install Info into \$$(infodir)"
	@echo "  install-html   Install HTML into \$$(htmldir)"
	@echo "  install-pdf    Install PDF into \$$(pdfdir)"
	@echo "  install-dvi    Install DVI into \$$(dvidir)"
	@echo "  install-ps     Install PS into \$$(psdir)"
	@echo "  installdirs    Create installation directories"
	@echo "  uninstall      Remove installed files"
	@echo
	@echo "Clean:"
	@echo "  mostlyclean    Remove auxiliary TeX files"
	@echo "  clean          Remove build outputs"
	@echo "  distclean      Same as clean (no configure files)"
	@echo "  maintainer-clean  Same as distclean"
	@echo
	@echo "Variables (override on the command line):"
	@echo "  MAKEINFO=$(MAKEINFO)  prefix=$(prefix)  DESTDIR=$(DESTDIR)"
	@echo "  HTML_MATH=$(HTML_MATH)  (MathJax in the browser needs JavaScript)"
	@echo "  html.css is included in HTML output (--css-include)"
	@echo "  pdfstyle.tex sets PDF link colours and multitable rules"
	@echo "  INFO_MATH_IMAGES=$(INFO_MATH_IMAGES)  (off; Info math is converted to text)"
	@echo "  infodir=$(infodir)"
	@echo "  htmldir=$(htmldir)  pdfdir=$(pdfdir)"
	@echo
	@echo "Examples:"
	@echo "  make"
	@echo "  make pdf"
	@echo "  make install-info prefix=\$$HOME/.local"
	@echo "  make help"

info: $(INFO_FILE)

$(INFO_FILE): $(TEXI_SRCS) Makefile $(INFO_MATH_CONVERTER)
	$(MKDIR_P) $(INFODIR)
	rm -f $(INFODIR)/$(PACKAGE).info-*
	$(MAKEINFO) --no-split -c INFO_MATH_IMAGES=$(INFO_MATH_IMAGES) -o $@ $(TEXI)
	python3 $(INFO_MATH_CONVERTER) $@

html: $(HTML_FILE)

$(HTML_FILE): $(TEXI_SRCS) Makefile html.css
	$(MKDIR_P) $(HTMLDIR)
	$(MAKEINFO) --html --no-split -c HTML_MATH=$(HTML_MATH) --css-include=html.css -o $@ $(TEXI)

pdf: $(PDF_FILE)

$(PDF_FILE): $(TEXI_SRCS) Makefile pdfstyle.tex
	$(MKDIR_P) $(PDFDIR)
	$(TEXI2PDF) --tidy -o $@ $(TEXI)

dvi: $(DVI_FILE)

$(DVI_FILE): $(TEXI_SRCS) Makefile pdfstyle.tex
	$(MKDIR_P) $(DVIDIR)
	$(TEXI2DVI) -o $@ $(TEXI)

ps: $(PS_FILE)

$(PS_FILE): $(DVI_FILE)
	$(MKDIR_P) $(PSDIR)
	dvips -o $@ $(DVI_FILE)

check: all

install: install-info

installdirs:
	$(MKDIR_P) "$(DESTDIR)$(infodir)"
	$(MKDIR_P) "$(DESTDIR)$(htmldir)"
	$(MKDIR_P) "$(DESTDIR)$(pdfdir)"
	$(MKDIR_P) "$(DESTDIR)$(dvidir)"
	$(MKDIR_P) "$(DESTDIR)$(psdir)"

install-info: info
	$(MKDIR_P) "$(DESTDIR)$(infodir)"
	$(INSTALL_DATA) $(INFO_FILE) "$(DESTDIR)$(infodir)/$(PACKAGE).info"
	-if test -n "$$(command -v install-info)"; then \
	  install-info --info-dir="$(DESTDIR)$(infodir)" \
	    "$(DESTDIR)$(infodir)/$(PACKAGE).info"; \
	fi

install-html: html
	$(MKDIR_P) "$(DESTDIR)$(htmldir)"
	$(INSTALL_DATA) $(HTML_FILE) "$(DESTDIR)$(htmldir)/$(PACKAGE).html"

install-pdf: pdf
	$(MKDIR_P) "$(DESTDIR)$(pdfdir)"
	$(INSTALL_DATA) $(PDF_FILE) "$(DESTDIR)$(pdfdir)/$(PACKAGE).pdf"

install-dvi: dvi
	$(MKDIR_P) "$(DESTDIR)$(dvidir)"
	$(INSTALL_DATA) $(DVI_FILE) "$(DESTDIR)$(dvidir)/$(PACKAGE).dvi"

install-ps: ps
	$(MKDIR_P) "$(DESTDIR)$(psdir)"
	$(INSTALL_DATA) $(PS_FILE) "$(DESTDIR)$(psdir)/$(PACKAGE).ps"

uninstall:
	-if test -n "$$(command -v install-info)"; then \
	  install-info --delete --info-dir="$(DESTDIR)$(infodir)" \
	    "$(DESTDIR)$(infodir)/$(PACKAGE).info"; \
	fi
	rm -f "$(DESTDIR)$(infodir)/$(PACKAGE).info"
	rm -f "$(DESTDIR)$(htmldir)/$(PACKAGE).html"
	rm -f "$(DESTDIR)$(pdfdir)/$(PACKAGE).pdf"
	rm -f "$(DESTDIR)$(dvidir)/$(PACKAGE).dvi"
	rm -f "$(DESTDIR)$(psdir)/$(PACKAGE).ps"

mostlyclean:
	rm -f $(PACKAGE).aux $(PACKAGE).cp $(PACKAGE).cps $(PACKAGE).fn \
	      $(PACKAGE).fns $(PACKAGE).ky $(PACKAGE).kys $(PACKAGE).log \
	      $(PACKAGE).pg $(PACKAGE).toc $(PACKAGE).tp $(PACKAGE).tps \
	      $(PACKAGE).vr $(PACKAGE).vrs $(PACKAGE).tmp

clean: mostlyclean
	rm -rf $(OUTDIR)

distclean: clean

maintainer-clean: distclean
