package main

import "testing"

func TestMapStructLayouts(t *testing.T) {
    if err := validateMapStructLayouts(); err != nil {
        t.Fatal(err)
    }
}