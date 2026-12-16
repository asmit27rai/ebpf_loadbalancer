package metrics

//go:generate go tool bpf2go -tags linux obs ../../bpf/obs_trace.c -- -isystem ../../bpf/headers -I/usr/include
