// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/NeoSymbian/store/server/internal/blob"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
)

const usage = "usage: neostore {serve | migrate | admin keygen --out PATH | admin import --file PATH | " +
	"admin bind-app --app SLUG --github-id ID | admin dev-key add --github-id ID --pubkey KEY --label TEXT | " +
	"admin dev-key revoke --pubkey KEY | admin uid-range --github-id ID [--another] | admin system-uids --github-id ID | " +
	"admin compat --file GRADES.json [--apply | --propose] [--source TEXT] | " +
	"admin ci-link add --github-id ID --repository OWNER/REPO --repository-id ID --workflow PATH [--dev-branch main] " +
	"[--env neostore] --app ID [--app ID...] | admin ci-link ls [--github-id ID] | admin ci-link rm ID | " +
	"admin ci-key add --link ID --pubkey KEY --label TEXT | " +
	"admin token new --github-id ID --app ID... --channel dev|stable... [--days 90] | admin token revoke ID}"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, args []string) error {
	switch {
	case len(args) == 1 && (args[0] == "help" || args[0] == "--help"):
		fmt.Println(usage)
		return nil
	case len(args) == 1 && args[0] == "migrate":
		repo, err := openDB(ctx)
		if err != nil {
			return err
		}
		defer repo.Close()
		return repo.Migrate(ctx)
	case len(args) == 1 && args[0] == "serve":
		return serve(ctx)
	case len(args) >= 2 && args[0] == "admin" && args[1] == "keygen":
		path, err := fileArgument("keygen", "out", "path for the new private key", args[2:])
		if err != nil {
			return err
		}
		return keygen(path)
	case len(args) >= 2 && args[0] == "admin" && args[1] == "import":
		path, err := fileArgument("import", "file", "path to the catalogue JSON", args[2:])
		if err != nil {
			return err
		}
		return importCatalogue(ctx, path)
	case len(args) >= 2 && args[0] == "admin" && args[1] == "bind-app":
		return bindApp(ctx, args[2:])
	case len(args) >= 3 && args[0] == "admin" && args[1] == "dev-key":
		return devKey(ctx, args[2], args[3:])
	case len(args) >= 2 && args[0] == "admin" && args[1] == "uid-range":
		return uidRange(ctx, args[2:])
	case len(args) >= 2 && args[0] == "admin" && args[1] == "compat":
		return compat(ctx, args[2:], os.Stdout)
	case len(args) >= 2 && args[0] == "admin" && args[1] == "system-uids":
		return systemUIDs(ctx, args[2:])
	case len(args) >= 3 && args[0] == "admin" && args[1] == "ci-link":
		return ciLink(ctx, args[2], args[3:])
	case len(args) >= 3 && args[0] == "admin" && args[1] == "ci-key" && args[2] == "add":
		return ciKey(ctx, args[3:])
	case len(args) >= 3 && args[0] == "admin" && args[1] == "token":
		return apiToken(ctx, args[2], args[3:])
	default:
		return errors.New(usage)
	}
}

func fileArgument(command, name, description string, args []string) (string, error) {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	path := flags.String(name, "", description)
	if err := flags.Parse(args); err != nil {
		return "", err
	}
	if *path == "" || flags.NArg() != 0 {
		return "", fmt.Errorf("usage: neostore admin %s --%s PATH", command, name)
	}
	return *path, nil
}

func keygen(path string) error {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(file, hex.EncodeToString(private.Seed()))
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(public))
	return nil
}

func loadSigningKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("STORE_SIGNING_KEY_FILE is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("signing key file must contain a 32-byte hex-encoded Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func openDB(ctx context.Context) (*db.DB, error) {
	url := os.Getenv("STORE_DATABASE_URL")
	if url == "" {
		return nil, errors.New("STORE_DATABASE_URL is required")
	}
	return db.Open(ctx, url)
}

func openImages() (*blob.Store, error) {
	secure := os.Getenv("STORE_S3_TLS")
	if secure != "" && secure != "true" && secure != "false" {
		return nil, errors.New("STORE_S3_TLS must be true or false")
	}
	return blob.New(blob.Config{
		Endpoint:  os.Getenv("STORE_S3_ENDPOINT"),
		AccessKey: os.Getenv("STORE_S3_ACCESS_KEY"),
		SecretKey: os.Getenv("STORE_S3_SECRET_KEY"),
		Bucket:    os.Getenv("STORE_S3_BUCKET"),
		Secure:    secure == "true",
	})
}

func importCatalogue(ctx context.Context, path string) error {
	var key ed25519.PrivateKey
	if file := os.Getenv("STORE_SIGNING_KEY_FILE"); file != "" {
		var err error
		key, err = loadSigningKey(file)
		if err != nil {
			return err
		}
	}
	repo, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer repo.Close()
	images, err := openImages()
	if err != nil {
		return err
	}
	return catalog.ImportWithKey(ctx, repo, images, path, key)
}

func serve(ctx context.Context) error {
	signingKey, err := loadSigningKey(os.Getenv("STORE_SIGNING_KEY_FILE"))
	if err != nil {
		return err
	}
	repo, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer repo.Close()
	images, err := openImages()
	if err != nil {
		return err
	}
	address := os.Getenv("STORE_LISTEN")
	if address == "" {
		address = "127.0.0.1:8080"
	}
	handler, err := storeHandler(repo, images, signingKey)
	if err != nil {
		return err
	}
	cert, key := os.Getenv("STORE_WEB_TLS_CERT"), os.Getenv("STORE_WEB_TLS_KEY")
	if (cert == "") != (key == "") {
		return errors.New("STORE_WEB_TLS_CERT and STORE_WEB_TLS_KEY must be configured together")
	}
	server := &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	if os.Getenv("STORE_CONSOLE_ENABLED") == "true" {
		go maintainReviewStaging(ctx, db.NewWorkflow(repo, images, signingKey))
	}
	done := make(chan error, 1)
	go func() {
		log.Printf("serving catalogue on %s", address)
		if cert != "" {
			done <- server.ListenAndServeTLS(cert, key)
			return
		}
		done <- server.ListenAndServe()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return errors.Join(err, server.Close())
		}
		return nil
	}
}
