package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"time"
)

type Response struct {
	BackendID string `json:"backend_id"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

func main() {
	id := flag.String("id", "unknown", "Backend identifier")
	addr := flag.String("listen", ":8080", "HTTP listen address")
	flag.Parse()

	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("healthy"))
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		response := Response{
			BackendID: *id,
			Message:   "Request handled by " + *id,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		}

		if err := json.NewEncoder(w).Encode(response); err != nil {
			log.Printf("response encoding failed: %v", err)
		}
	})

	server := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("Starting %s on %s", *id, *addr)

	log.Fatal(server.ListenAndServe())
}
