.PHONY: generate build clean

generate:
	BPF2GO_CFLAGS="-O2 -g -Wall -Werror" go generate ./cmd/ebpf_lb

build: generate
	mkdir -p bin
	go build -o bin/ebpf_lb ./cmd/ebpf_lb

clean:
	rm -f bin/ebpf_lb