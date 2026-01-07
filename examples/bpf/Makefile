# Makefile for compiling BPF programs
#
# Prerequisites:
#   - clang (>= 10)
#   - linux-headers or kernel source
#   - libbpf-dev
#
# Usage:
#   make          # Build all BPF programs
#   make clean    # Remove compiled files

CLANG ?= clang
LLVM_STRIP ?= llvm-strip

# Detect architecture
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

# BPF compiler flags
BPF_CFLAGS := -O2 -g -target bpf
BPF_CFLAGS += -D__TARGET_ARCH_$(ARCH)
BPF_CFLAGS += -Wall -Wno-unused-value -Wno-pointer-sign
BPF_CFLAGS += -Wno-compare-distinct-pointer-types

# Include paths (adjust if needed)
INCLUDES := -I/usr/include
INCLUDES += -I/usr/include/$(shell uname -m)-linux-gnu

# Source and output files
BPF_SRCS := $(wildcard *.bpf.c)
BPF_OBJS := $(BPF_SRCS:.c=.o)

.PHONY: all clean

all: $(BPF_OBJS)

%.bpf.o: %.bpf.c
	$(CLANG) $(BPF_CFLAGS) $(INCLUDES) -c $< -o $@

clean:
	rm -f *.bpf.o
