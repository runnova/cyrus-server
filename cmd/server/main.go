package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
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

	adminToken := os.Getenv("ADMIN_TOKEN")
	if len(adminToken) < 32 {
		log.Fatal("ADMIN_TOKEN must be at least 32 characters")
	}

	pool, err := db.New(context.Background(), databaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	public, admin, err := apphttp.New(pool, sessionTTL, adminToken)
	if err != nil {
		log.Fatal(err)
	}

	publicServer := &http.Server{
		Addr:              ":" + port,
		Handler:           public,
		ReadHeaderTimeout: 10 * time.Second,
	}

	adminAddr := os.Getenv("ADMIN_ADDR")
	if adminAddr == "" {
		adminAddr = "127.0.0.1:9090"
	}

	adminServer := &http.Server{
		Addr:              adminAddr,
		Handler:           admin,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	go func() {
		log.Printf("public listening on :%s", port)
		if err := publicServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	go func() {
		log.Printf("admin listening on %s", adminAddr)
		if err := adminServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_ = publicServer.Shutdown(ctx)
	_ = adminServer.Shutdown(ctx)
}
