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
	ID uint32
	Name string
	URL string
}

type state struct {
	target Target
	healthy bool
	failCount int
	passCount int
}

type Checker struct {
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
			results := make([]bool, len(c.states))
			var wg sync.WaitGroup
			for i, st := range c.states {
				wg.Add(1)
				go func(idx int, url string) {
					defer wg.Done()
					results[idx] = c.probe(ctx, url)
				}(i, st.target.URL)
			}
			wg.Wait()
			changed := false
			for i, st := range c.states {
				if results[i] {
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
			}
			if changed {
				healthy := make([]Target, 0, len(c.states))
				for _, st := range c.states {
					if st.healthy {
						healthy = append(healthy, st.target)
					}
				}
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