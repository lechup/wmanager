package winagent

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/console"
	"github.com/lechup/wmanager/agent/internal/secondfactor"
)

// The second factor's pipe as the agent serves it, for a test machine's trial with wmanager-cp.dll registered (v1.5,
// part 45b-1): WMANAGER_TEST_2FA_LIVE=serve, as SYSTEM, serves the pipe for WMANAGER_TEST_2FA_MINUTES (10 by
// default), the account named in WMANAGER_TEST_2FA_DIR\account.txt covered with the TOTP secret in secret.hex, every
// other account not; its log and the steps taken in that folder.
func TestSecondFactorLive(t *testing.T) {
	step, dir := os.Getenv("WMANAGER_TEST_2FA_LIVE"), os.Getenv("WMANAGER_TEST_2FA_DIR")
	if step != "serve" || dir == "" {
		t.Skip("WMANAGER_TEST_2FA_LIVE=serve and WMANAGER_TEST_2FA_DIR: a test machine's trial")
	}
	if system, err := RunningAsSystem(); err != nil || !system {
		t.Fatalf("run as SYSTEM: %v %v", system, err)
	}
	minutes := 10
	if m, err := strconv.Atoi(os.Getenv("WMANAGER_TEST_2FA_MINUTES")); err == nil && m > 0 {
		minutes = m
	}
	name, err := os.ReadFile(filepath.Join(dir, "account.txt"))
	if err != nil {
		t.Fatal(err)
	}
	hexSecret, err := os.ReadFile(filepath.Join(dir, "secret.hex"))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(hexSecret)))
	if err != nil {
		t.Fatal(err)
	}
	covered, err := ResolveAccount(strings.TrimSpace(string(name)), "")
	if err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(dir, "serve.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	log := slog.New(slog.NewTextHandler(logFile, nil))
	words := &console.Console{Lang: console.Language("")}
	c := &secondfactor.Checker{
		Resolve: ResolveAccount,
		Covered: func(sid string) (bool, error) { return sid == covered.SID, nil },
		Factor: func(sid string) (secondfactor.Factor, error) {
			if sid != covered.SID {
				return secondfactor.Factor{}, errors.New("not covered")
			}
			return secondfactor.Factor{TOTP: secret}, nil
		},
		Steps: &secondfactor.Steps{Path: filepath.Join(dir, secondfactor.StepsFile)},
		Words: func(key string) string { return words.T(key) },
		Now:   time.Now,
		Log:   log,
	}
	log.Info("serving", "covered", covered.SID, "minutes", minutes, "lang", words.Lang)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(minutes)*time.Minute)
	defer cancel()
	if err := ServeSecondFactor(ctx, func(a secondfactor.Asker, line []byte) []byte {
		return c.Check(a, line).Line()
	}, log); err != nil {
		t.Fatal(err)
	}
	log.Info("stopped")
}
