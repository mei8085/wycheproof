//go:build go1.27

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"

	"github.com/c2sp/wycheproof/vectorgen"
)

func runLint(args []string) int {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	schemasDir := fs.String("schemas-dir", "", "directory containing schema files (default: embedded)")
	vectorsDirs := fs.String("vectors-dir", "testvectors_v1", "comma-separated directories containing vector files")
	filter := fs.String("vector-filter", "", "regexp; only validate vector files matching")
	recheckPBKDF := fs.Bool("recheck-pbkdf", false, "re-derive PBKDF2 vectors and check their declared results")
	maxIterations := fs.Int("pbkdf-max-iterations", vectorgen.DefaultPBKDFMaxIterations, "largest iterationCount to re-derive")
	maxWork := fs.Uint64("pbkdf-max-work", vectorgen.DefaultPBKDFMaxWork, "largest total PBKDF2 work (HMAC blocks) per vector file")
	maxDKLen := fs.Int("pbkdf-max-dklen", vectorgen.DefaultPBKDFMaxDKLen, "largest dkLen to re-derive, in bytes")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: vectorgen lint [flags]

Validate Wycheproof JSON vector files against their declared schemas and
against structural invariants (single test-group type per file, unique tcIds,
accurate numberOfTests).

With --recheck-pbkdf, PBKDF2 vectors are additionally re-derived and their
declared results checked. That check is bounded in cost; records skipped for
cost, unsupported algorithms, and records without rejection evidence do not
count as passed. Structural validation is still reported separately.

Flags:
`)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := vectorgen.LintOptions{
		VectorDirs:   strings.Split(*vectorsDirs, ","),
		Log:          log.Printf,
		RecheckPBKDF: *recheckPBKDF,
		PBKDF: vectorgen.PBKDFOptions{
			MaxIterations: *maxIterations,
			MaxWork:       *maxWork,
			MaxDKLen:      *maxDKLen,
		},
	}

	if *schemasDir != "" {
		opts.SchemasFS = os.DirFS(*schemasDir)
		log.Printf("reading schemas from %q", *schemasDir)
	} else {
		log.Printf("reading schemas from embedded wycheproof.Schemas")
	}
	log.Printf("reading vectors from %q", opts.VectorDirs)

	if *filter != "" {
		re, err := regexp.Compile(*filter)
		if err != nil {
			fmt.Fprintf(os.Stderr, "vectorgen lint: invalid filter regexp: %v\n", err)
			return 2
		}
		opts.Filter = re
		log.Printf("filtering vectors with %q", *filter)
	}

	results, err := vectorgen.Lint(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vectorgen lint: %v\n", err)
		return 1
	}

	log.Printf("linted %d vector files", results.Total)
	log.Printf("valid: %d", results.Valid)
	log.Printf("invalid: %d", results.Invalid)
	log.Printf("no schema: %d", results.NoSchema)

	exit := 0
	if results.Invalid > 0 || results.NoSchema > 0 {
		exit = 1
	}

	if *recheckPBKDF {
		p := results.PBKDF
		log.Printf("pbkdf2: %d files rechecked", p.Files)
		log.Printf("pbkdf2 verified: %d", p.Verified)
		log.Printf("pbkdf2 rejected (expected): %d", p.Rejected)
		log.Printf("pbkdf2 failed: %d", p.Failed)
		log.Printf("pbkdf2 unsupported: %d", p.Unsupported)
		log.Printf("pbkdf2 cost-exceeded (not executed): %d", p.CostExceeded)
		log.Printf("pbkdf2 not-checked: %d", p.NotChecked)
		if !p.OK() {
			exit = 1
		}
	}

	return exit
}
