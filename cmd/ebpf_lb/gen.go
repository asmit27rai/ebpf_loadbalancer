package main

//go:generate go tool bpf2go -tags linux xdp ../../bpf/xdp_lb.c -- -isystem ../../bpf/headers -I/usr/include
