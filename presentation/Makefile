export PATH := $(HOME)/.local/bin:$(HOME)/.TinyTeX/bin/x86_64-linux:$(PATH)
BUILD_DIR := build
PREVIEW_DIR := $(BUILD_DIR)/previews
PDFLATEX := pdflatex -interaction=nonstopmode -halt-on-error -output-directory=$(BUILD_DIR)

.PHONY: all slides notes preview clean

all: slides

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR) $(PREVIEW_DIR)

slides: $(BUILD_DIR)
	$(PDFLATEX) -jobname=veritas_slides main.tex
	$(PDFLATEX) -jobname=veritas_slides main.tex

notes: $(BUILD_DIR)
	$(PDFLATEX) -jobname=veritas_slides_notes "\def\WITHNOTES{}\input{main.tex}"
	$(PDFLATEX) -jobname=veritas_slides_notes "\def\WITHNOTES{}\input{main.tex}"

preview: slides
	rm -f $(PREVIEW_DIR)/slide-*.png
	pdftoppm -png -r 150 $(BUILD_DIR)/veritas_slides.pdf $(PREVIEW_DIR)/slide
	@echo "Rendered slide PNGs in $(PREVIEW_DIR)/"

clean:
	rm -rf $(BUILD_DIR)
