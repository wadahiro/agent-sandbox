// asb is the agent-sandbox command. For now it has only the proxy subcommand (prototype).
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/wadahiro/agent-sandbox/internal/proxy"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "proxy" {
		fmt.Fprintln(os.Stderr, "usage: asb proxy -config <file>")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file (JSON)")
	debug := fs.Bool("debug", false, "debug log (tokens are never printed)")
	fs.Parse(os.Args[2:])
	if *cfgPath == "" {
		fs.Usage()
		os.Exit(2)
	}
	cfg, err := proxy.LoadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(1)
	}
	lvl := slog.LevelInfo
	if *debug {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	s := proxy.New(cfg, log)
	addrs, err := s.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "start:", err)
		os.Exit(1)
	}
	for name, a := range addrs {
		log.Info("listening", "profile", name, "addr", a)
	}
	log.Info("ca", "pem", cfg.CA.Dir+"/ca.pem")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	s.Close()
}
