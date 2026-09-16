package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"example.com/go-api/internal/db"
	apphttp "example.com/go-api/internal/http"
)

func main() {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		log.Fatal("DATABASE_URL is required")
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	sessionTTL := 720 * time.Hour
	if value := os.Getenv("SESSION_TTL"); value != "" {
		parsed, err := time.ParseDuration(value)
		if err != nil {
			log.Fatal(err)
		}
		sessionTTL = parsed
	}

	pool, err := db.New(context.Background(), databaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           apphttp.NewRouter(pool, sessionTTL),
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Println(`
  /$$$$$$
 /$$__  $$
| $$  \__/ /$$   /$$  /$$$$$$  /$$   /$$  /$$$$$$$
| $$      | $$  | $$ /$$__  $$| $$  | $$ /$$_____/
| $$      | $$  | $$| $$  \__/| $$  | $$|  $$$$$$
| $$    $$| $$  | $$| $$      | $$  | $$ \____  $$
|  $$$$$$/|  $$$$$$$| $$      |  $$$$$$/ /$$$$$$$/
 \______/  \____  $$|__/       \______/ |_______/
           /$$  | $$
          |  $$$$$$/
           \______/
	`)

	log.Printf("CYRUS is listening on :%s", port)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
