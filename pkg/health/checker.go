package health

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

type Target struct {
	ID uint32 `json:"id"`
	Name string `json:"name"`
	URL string `json:"url"`
}

type Status struct {
	Target Target `json:"target"`
	Healthy bool `json:"healthy"`
}

type state struct {
	target Target
	healthy bool
	failCount int
	passCount int
}

type Checker struct {
	mu sync.RWMutex
	states []*state
	failThreshold int
	recoverThreshold int
	client *http.Client
}

func NewChecker(targets []Target, failThreshold, recoverThreshold int, timeout time.Duration) *Checker {
	states := make([]*state, len(targets))
	for i, t := range targets {
		states[i] = &state{target: t, healthy: true}
	}
	return &Checker{
		states: states,
		failThreshold: failThreshold,
		recoverThreshold: recoverThreshold,
		client: &http.Client{Timeout: timeout},
	}
}

func (c *Checker) UpdateTargets(targets []Target) {
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := make(map[uint32]*state, len(c.states))
	for _, st := range c.states {
		prev[st.target.ID] = st
	}
	next := make([]*state, len(targets))
	for i, t := range targets {
		if old, ok := prev[t.ID]; ok && old.target.URL == t.URL {
			old.target = t
			next[i] = old
		} else {
			next[i] = &state{target: t, healthy: true}
		}
	}
	c.states = next
}

func (c *Checker) Snapshot() []Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Status, len(c.states))
	for i, st := range c.states {
		out[i] = Status{Target: st.target, Healthy: st.healthy}
	}
	return out
}

func (c *Checker) Targets() []Target {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Target, len(c.states))
	for i, st := range c.states {
		out[i] = st.target
	}
	return out
}

func (c *Checker) probe(ctx context.Context, url string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (c *Checker) Run(ctx context.Context, interval time.Duration, onChange func(healthy []Target)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			targets := c.Targets()
			results := make(map[uint32]bool, len(targets))
			var resMu sync.Mutex
			var wg sync.WaitGroup
			for _, t := range targets {
				wg.Add(1)
				go func(target Target) {
					defer wg.Done()
					ok := c.probe(ctx, target.URL)
					resMu.Lock()
					results[target.ID] = ok
					resMu.Unlock()
				}(t)
			}
			wg.Wait()
			changed := false
			var healthy []Target

			c.mu.Lock()
			for _, st := range c.states {
				ok, probed := results[st.target.ID]
				if !probed {
					if st.healthy {
						healthy = append(healthy, st.target)
					}
					continue
				}
				if ok {
					st.failCount = 0
					if !st.healthy {
						st.passCount++
						if st.passCount >= c.recoverThreshold {
							st.healthy = true
							st.passCount = 0
							changed = true
							log.Printf("%s (%s) recovered -> healthy", st.target.Name, st.target.URL)
						}
					}
				} else {
					st.passCount = 0
					if st.healthy {
						st.failCount++
						if st.failCount >= c.failThreshold {
							st.healthy = false
							st.failCount = 0
							changed = true
							log.Printf("%s (%s) failed %dx -> unhealthy", st.target.Name, st.target.URL, c.failThreshold)
						}
					}
				}
				if st.healthy {
					healthy = append(healthy, st.target)
				}
			}
			c.mu.Unlock()
			if changed {
				onChange(healthy)
			}
		}
	}
}

func FormatNames(targets []Target) string {
	out := ""
	for i, t := range targets {
		if i > 0 {
			out += ", "
		}
		out += fmt.Sprintf("%s(id=%d)", t.Name, t.ID)
	}
	return out
}