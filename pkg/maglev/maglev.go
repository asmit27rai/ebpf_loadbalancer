package maglev

import (
	"fmt"
	"sort"
	"errors"
	"encoding/binary"
	"crypto/sha256"
)

type Table struct {
	backends []string
	slots []uint32
}

func New(backends []string, m int) (*Table, error) {
	if !isPrime(m) {
		return nil, fmt.Errorf("table size %d must be prime", m)
	}
	if len(backends) == 0 {
		return nil, errors.New("at least one backend is required")
	}
	if len(backends) > m {
		return nil, errors.New("backend count cannot exceed table size")
	}
	names := append([]string(nil), backends...)
	sort.Strings(names)
	for i, name := range names {
		if name == "" {
			return nil, errors.New("backend name cannot be empty")
		}
		if i > 0 && names[i-1] == name {
			return nil, fmt.Errorf("duplicate backend: %s", name)
		}
	}
	n := len(names)
	offset := make([]int, n)
	skip := make([]int, n)
	next := make([]int, n)
	for i, name := range names {
		offset[i] = int(hash64("offset", name) % uint64(m))
		skip[i] = int(hash64("skip", name)%uint64(m-1)) + 1
	}
	slots := make([]int, m)
	for i := range slots {
		slots[i] = -1
	}
	filled := 0
	for filled < m {
		for i := 0; i < n; i++ {
			var candidate int
			for attempts := 0; attempts < m; attempts++ {
				candidate = (offset[i] + next[i]*skip[i]) % m
				next[i]++
				if slots[candidate] == -1 {
					break
				}
			}
			if slots[candidate] != -1 {
				return nil, errors.New("failed to find an empty slot")
			}
			slots[candidate] = i
			filled++
			if filled == m {
				break
			}
		}
	}
	result := make([]uint32, m)
	for i, backendIndex := range slots {
		result[i] = uint32(backendIndex)
	}
	return &Table{
		backends: names,
		slots:    result,
	}, nil
}
func hash64(domain, value string) uint64 {
	input := domain + "\x00" + value
	sum := sha256.Sum256([]byte(input))
	return binary.BigEndian.Uint64(sum[:8])
}
func isPrime(n int) bool {
	if n < 2 {
		return false
	}
	for i := 2; i <= n/i; i++ {
		if n%i == 0 {
			return false
		}
	}

	return true
}
func (t *Table) Lookup(key string) string {
	index := hash64("key", key) % uint64(len(t.slots))
	backendIndex := t.slots[index]
	return t.backends[backendIndex]
}
func (t *Table) Slots() []string {
	result := make([]string, len(t.slots))
	for i, backendIndex := range t.slots {
		result[i] = t.backends[backendIndex]
	}
	return result
}
func (t *Table) Size() int {
	return len(t.slots)
}