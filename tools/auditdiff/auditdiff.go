// Command auditdiff performs a read-only security change audit between two
// versions of a Wycheproof test vector corpus.
//
// Usage:
//
//	auditdiff --old <dir|file> --new <dir|file> [--old-label <text>] [--new-label <text>] [--out <file>]
//
// The two arguments may each be a corpus directory containing *.json vector
// files or a single vector file. Files are matched by base name. The audit
// identifies attack scenarios by their full cryptographic context rather
// than tcId, so pure renumbering and regrouping are reported separately from
// removed attack coverage, changed expectations and ambiguous
// correspondences. Neither input path is ever modified.
//
// The machine-readable JSON report is written to --out (or stdout). A short
// human-readable summary is written to stderr. The exit status is non-zero
// only when the audit itself could not be run; findings such as weakened
// expectations or audit gaps are data, not tool failures.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/c2sp/wycheproof/audit"
)

func main() {
	oldPath := flag.String("old", "", "path to the old corpus directory or vector file")
	newPath := flag.String("new", "", "path to the new corpus directory or vector file")
	oldLabel := flag.String("old-label", "", "label for the old version (for example a git tag)")
	newLabel := flag.String("new-label", "", "label for the new version (for example a git tag)")
	outPath := flag.String("out", "", "write the JSON report to this file instead of stdout")
	flag.Parse()

	if *oldPath == "" || *newPath == "" {
		fmt.Fprintln(os.Stderr, "auditdiff: both --old and --new are required")
		flag.Usage()
		os.Exit(2)
	}

	oldFS, oldRoot, err := openVersion(*oldPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "auditdiff: old version: %v\n", err)
		os.Exit(1)
	}
	newFS, newRoot, err := openVersion(*newPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "auditdiff: new version: %v\n", err)
		os.Exit(1)
	}

	rep, err := audit.AuditFS(oldFS, newFS, audit.Options{
		Old: audit.VersionRef{Label: *oldLabel, Root: oldRoot},
		New: audit.VersionRef{Label: *newLabel, Root: newRoot},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "auditdiff: %v\n", err)
		os.Exit(1)
	}

	out := os.Stdout
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "auditdiff: cannot open report file: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		out = f
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintf(os.Stderr, "auditdiff: writing report: %v\n", err)
		os.Exit(1)
	}

	writeSummary(os.Stderr, rep)
}

// openVersion turns a directory or file path into an fs.FS rooted where the
// audit expects vector JSON files, plus a display path. Files are opened
// read-only through the filesystem abstraction; the audit package never
// creates or mutates anything.
func openVersion(path string) (fs.FS, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, "", err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", err
	}
	if info.IsDir() {
		return os.DirFS(path), abs, nil
	}
	// Present a single file as a one-entry corpus containing only that
	// file, rooted at its own name.
	return &singleFileFS{dir: filepath.Dir(abs), name: filepath.Base(abs)}, abs, nil
}

// singleFileFS exposes exactly one JSON file at the root of an fs.FS so
// the directory-oriented audit API can audit an individual vector file.
type singleFileFS struct {
	dir  string
	name string
}

func (s *singleFileFS) Open(name string) (fs.File, error) {
	if name != "." && name != s.name {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return os.DirFS(s.dir).Open(name)
}

func (s *singleFileFS) ReadFile(name string) ([]byte, error) {
	if name != s.name {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return os.ReadFile(filepath.Join(s.dir, name))
}

func (s *singleFileFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name != "." {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []fs.DirEntry
	for _, e := range entries {
		if e.Name() == s.name {
			out = append(out, e)
		}
	}
	return out, nil
}

func writeSummary(w io.Writer, rep *audit.Report) {
	c := rep.Counts
	fmt.Fprintf(w, "auditdiff summary (%q -> %q)\n", rep.OldVersion.Label, rep.NewVersion.Label)
	fmt.Fprintf(w, "  records: %d old, %d new\n", c.OldRecords, c.NewRecords)
	fmt.Fprintf(w, "  equivalent contexts: %d (renumbered %d, regrouped %d, purely administrative %d)\n",
		c.Equivalent, c.Renumbered, c.Regrouped, c.Administrative)
	fmt.Fprintf(w, "  result changes: %d (weakened %d, strengthened %d)\n",
		c.ResultChanged, c.Weakened, c.Strengthened)
	fmt.Fprintf(w, "  flag changes: %d\n", c.FlagChanged)
	fmt.Fprintf(w, "  coverage: %d removed, %d added\n", c.CoverageRemoved, c.CoverageAdded)
	fmt.Fprintf(w, "  ambiguous contexts: %d (%d records)\n", c.AmbiguousContexts, c.AmbiguousRecords)
	fmt.Fprintf(w, "  audit gaps: %d\n", c.AuditGaps)
}
