// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/api"
	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/blob"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/mail"
	"github.com/NeoSymbian/store/server/internal/reports"
	"github.com/NeoSymbian/store/server/internal/web"
)

func storeHandler(repo *db.DB, images *blob.Store, signingKey ed25519.PrivateKey) (http.Handler, error) {
	trustCF, err := webEnabled("STORE_TRUST_CF_IP")
	if err != nil {
		return nil, err
	}
	public, err := webEnabled("STORE_WEB_ENABLED")
	if err != nil {
		return nil, err
	}
	console, err := webEnabled("STORE_CONSOLE_ENABLED")
	if err != nil {
		return nil, err
	}
	if !public && !console {
		return api.New(repo, images, signingKey, api.Options{TrustCFConnectingIP: trustCF}), nil
	}
	origin, err := url.Parse(os.Getenv("STORE_WEB_ORIGIN"))
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return nil, errors.New("STORE_WEB_ORIGIN must be an HTTPS origin without a path")
	}
	var desk *reports.Desk
	if public {
		desk = reportDesk(repo, origin.String())
	}
	phone := api.New(repo, images, signingKey, api.Options{TrustCFConnectingIP: trustCF, Reports: desk})

	var workflow web.Workflow
	if console {
		workflow = db.NewWorkflow(repo, images, signingKey)
	}
	site := web.New(repo, workflow)
	if desk != nil {
		site.WithReports(desk, repo)
	}
	mux := http.NewServeMux()
	mux.Handle("/", phone)
	assets := http.NewServeMux()
	site.RegisterPublic(assets)
	webSurface := servePublicHTTPS(origin, assets)
	mux.Handle("GET /store-assets/store.css", webSurface)
	mux.Handle("GET /store-assets/upload.js", webSurface)
	mux.Handle("GET /store-assets/favicon.svg", webSurface)
	mux.Handle("GET /store-assets/inter.ttf", webSurface)
	mux.Handle("GET /store-assets/inter.ttf.license", webSurface)
	if public {
		mux.Handle("GET /{$}", webSurface)
		mux.Handle("GET /apps/{slug}", webSurface)
		mux.Handle("GET /apps/{slug}/report", webSurface)
		mux.Handle("POST /apps/{slug}/report", webSurface)
		mux.Handle("GET /r/{tracker}", webSurface)
		mux.Handle("POST /r/{tracker}", webSurface)
		mux.Handle("POST /hooks/mail", http.HandlerFunc(desk.Inbound))
	}
	if console {
		edgeSecret := os.Getenv("STORE_WEB_EDGE_SECRET")
		if edgeSecret == "" && os.Getenv("STORE_WEB_TLS_CERT") == "" {
			return nil, errors.New("console requires STORE_WEB_EDGE_SECRET or direct TLS")
		}
		owner, err := githubOwner()
		if err != nil {
			return nil, err
		}
		auth.Stylesheet = web.AssetURL("store.css")
		login, err := auth.New(auth.Config{
			Origin:       origin.String(),
			ClientID:     os.Getenv("STORE_GITHUB_CLIENT_ID"),
			ClientSecret: os.Getenv("STORE_GITHUB_CLIENT_SECRET"),
			EdgeSecret:   edgeSecret,
			OwnerID:      owner,
		}, repo)
		if err != nil {
			return nil, err
		}
		consoleRoutes := http.NewServeMux()
		consoleRoutes.HandleFunc("GET /console", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/console/", http.StatusSeeOther)
		})
		login.Register(consoleRoutes)
		site.RegisterConsole(consoleRoutes, login)
		protected := login.Guard(consoleRoutes)
		mux.Handle("/console", protected)
		mux.Handle("/console/", protected)
		// Builds publish here with the package's own key, no session (NS18).
		mux.Handle("POST /v1/dev/releases", site.MachineUpload(time.Now))
	}
	return mux, nil
}

// reportDesk is NS23's: mail through Postmark when STORE_MAIL_TOKEN is set (else reports work without mail), replies
// to STORE_MAIL_INBOUND+<tracker>, Postmark's inbound webhook guarded by STORE_MAIL_INBOUND_SECRET (basic auth).
func reportDesk(repo *db.DB, origin string) *reports.Desk {
	var sender mail.Sender = mail.Off{}
	if token := os.Getenv("STORE_MAIL_TOKEN"); token != "" {
		sender = mail.Postmark{Token: token, From: os.Getenv("STORE_MAIL_FROM")}
	}
	return &reports.Desk{Store: repo, Mail: sender, Origin: origin, AdminEmail: os.Getenv("STORE_MAIL_ADMIN"),
		InboundAddress: os.Getenv("STORE_MAIL_INBOUND"), InboundSecret: os.Getenv("STORE_MAIL_INBOUND_SECRET")}
}

func servePublicHTTPS(origin *url.URL, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The public pages carry no privileges. Their transport scheme is set
		// by Cloudflare or direct TLS; the console has its own origin guard.
		if !strings.EqualFold(r.Host, origin.Host) {
			http.NotFound(w, r)
			return
		}
		if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
			target := *origin
			target.Path, target.RawPath, target.RawQuery = r.URL.Path, r.URL.RawPath, r.URL.RawQuery
			http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func webEnabled(name string) (bool, error) {
	switch os.Getenv(name) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be true or false", name)
	}
}

func githubOwner() (int64, error) {
	owner, err := strconv.ParseInt(os.Getenv("STORE_GITHUB_OWNER_ID"), 10, 64)
	if err != nil || owner <= 0 {
		return 0, errors.New("STORE_GITHUB_OWNER_ID must be a positive numeric GitHub user ID")
	}
	return owner, nil
}

func maintainReviewStaging(ctx context.Context, workflow *db.Workflow) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweepCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			err := workflow.Prune(sweepCtx)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Warn("Store review staging cleanup failed", "error", err)
			}
		}
	}
}

func bindApp(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("bind-app", flag.ContinueOnError)
	slug := flags.String("app", "", "existing listing slug")
	id := flags.Int64("github-id", 0, "verified developer's numeric GitHub ID")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *slug == "" || *id <= 0 || flags.NArg() != 0 {
		return errors.New("usage: neostore admin bind-app --app SLUG --github-id ID")
	}
	owner, err := githubOwner()
	if err != nil {
		return err
	}
	repo, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer repo.Close()
	return db.NewWorkflow(repo, nil, nil).BindApp(ctx, owner, *id, *slug)
}

// devKey registers or revokes a developer's .npk signing key from the operator CLI.
func devKey(ctx context.Context, action string, args []string) error {
	flags := flag.NewFlagSet("dev-key", flag.ContinueOnError)
	id := flags.Int64("github-id", 0, "developer's numeric GitHub ID")
	pubkey := flags.String("pubkey", "", "Ed25519 public key, 64 hex digits or base64")
	label := flags.String("label", "", "label shown in the console")
	if err := flags.Parse(args); err != nil {
		return err
	}
	pub, err := db.ParsePublicKey(*pubkey)
	if err != nil || flags.NArg() != 0 || (action == "add" && (*id <= 0 || *label == "")) ||
		(action != "add" && action != "revoke") {
		return errors.New("usage: neostore admin dev-key add --github-id ID --pubkey KEY --label TEXT | " +
			"admin dev-key revoke --pubkey KEY")
	}
	repo, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer repo.Close()
	if action == "revoke" {
		return repo.RevokeKeyByPub(ctx, pub)
	}
	return repo.AddKey(ctx, *id, pub, *label)
}

// uidRange gives a developer their first UID block, or with --another one more, and prints it.
func uidRange(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("uid-range", flag.ContinueOnError)
	id := flags.Int64("github-id", 0, "developer's numeric GitHub ID")
	another := flags.Bool("another", false, "reserve an additional block")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *id <= 0 || flags.NArg() != 0 {
		return errors.New("usage: neostore admin uid-range --github-id ID [--another]")
	}
	repo, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer repo.Close()
	block, err := repo.ReserveUIDs(ctx, *id, *another)
	if err != nil {
		return err
	}
	fmt.Println(block)
	return nil
}

// systemUIDs gives NeoSymbian's own UID block to the account that publishes the ROM apps (NS18).
func systemUIDs(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("system-uids", flag.ContinueOnError)
	id := flags.Int64("github-id", 0, "the system developer's numeric GitHub ID")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *id <= 0 || flags.NArg() != 0 {
		return errors.New("usage: neostore admin system-uids --github-id ID")
	}
	repo, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer repo.Close()
	return repo.GrantSystemUIDs(ctx, *id)
}
