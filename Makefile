.PHONY: generate build clean

generate:
	BPF2GO_CFLAGS="-O2 -g -Wall -Werror" go generate ./...

build: generate
	mkdir -p bin
	go build -o bin/ebpf_lb ./cmd/ebpf_lb

test: generate
	go test -exec sudo -v ./...

clean:
	rm -rf bin cmd/ebpf_lb/*_bpfel.go cmd/ebpf_lb/*_bpfeb.go cmd/ebpf_lb/*.o pkg/metrics/*_bpfel.go pkg/metrics/*_bpfeb.go pkg/metrics/*.o
