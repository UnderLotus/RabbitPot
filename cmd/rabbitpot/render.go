package main

import (
	"flag"
	"fmt"
	"path/filepath"

	"github.com/underlotus/rabbitpot/internal/config"
	"github.com/underlotus/rabbitpot/internal/gen"
)

func runRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	var (
		configPath string
		outDir     string
		image      string
	)
	fs.StringVar(&configPath, "config", "decoys.yaml", "Path to existing decoys.yaml")
	fs.StringVar(&outDir, "out", ".", "Output directory for docker-compose.yml, logs/, and state/")
	fs.StringVar(&image, "image", gen.DefaultImage, "Docker image name for docker-compose.yml")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if err := writeComposeAndEnv(outDir, cfg, image); err != nil {
		return err
	}

	fmt.Print(gen.FormatSummary(cfg, 0))
	fmt.Printf("\nRendered %s (and logs/<id>/, state/) from %s\n",
		filepath.Join(outDir, "docker-compose.yml"), configPath)
	return nil
}
