.PHONY: build generate clean

# tinybpf runs as a Go tool, built from this checkout (go.mod's tool directive); set TINYBPF=tinybpf to use a tinybpf
# on PATH instead. make can't see all the object is built from, such as the bpf package and tinybpf itself, so build
# always runs tinybpf, which caches its work.
TINYBPF   ?= go tool tinybpf
NAME      := $(notdir $(CURDIR))
BUILD_DIR := build

build:
	$(TINYBPF) build --verbose ./bpf

generate: build
	$(TINYBPF) generate --output internal/loader/$(NAME)_bpf.go $(BUILD_DIR)/$(NAME).bpf.o

clean:
	rm -rf $(BUILD_DIR)
