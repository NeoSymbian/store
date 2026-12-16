// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/NeoSymbian/store/server/internal/db"
)

const compatUsage = "usage: neostore admin compat --file GRADES.json [--apply | --propose] [--source TEXT]"

// compat prints how a grades file (a Pixel run's, NS24) changes the classic releases, and stores it with --apply or
// queues it for the owner's console with --propose.
func compat(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("compat", flag.ContinueOnError)
	path := flags.String("file", "", "grades JSON: [{app, version, compat}]")
	apply := flags.Bool("apply", false, "store the grades now")
	propose := flags.Bool("propose", false, "queue the grades on the console's Grades page")
	source := flags.String("source", "", "where the grades come from, e.g. the build name")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 || (*apply && *propose) {
		return errors.New(compatUsage)
	}
	changes, err := readGrades(*path)
	if err != nil {
		return err
	}
	repo, err := openDB(ctx)
	if err != nil {
		return err
	}
	defer repo.Close()
	diffs, err := repo.DiffGrades(ctx, changes)
	if err != nil {
		return err
	}
	printGrades(out, diffs)
	switch {
	case *apply:
		owner, err := githubOwner()
		if err != nil {
			return err
		}
		return repo.ApplyGrades(ctx, owner, diffs, *source)
	case *propose:
		return repo.ProposeGrades(ctx, diffs, *source)
	}
	fmt.Fprintln(out, "dry run: nothing stored (--apply or --propose)")
	return nil
}

func readGrades(path string) ([]db.GradeChange, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var changes []db.GradeChange
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&changes); err != nil {
		return nil, fmt.Errorf("decode grades: %w", err)
	}
	return changes, nil
}

func printGrades(out io.Writer, diffs []db.GradeDiff) {
	for _, d := range diffs {
		before := "-"
		if d.Before != nil {
			before = d.Before.Grade
		}
		note := ""
		if d.Channel == "stable" && d.Compat.Grade != "A" && d.Compat.Grade != "B" {
			note = " (back to dev)"
		}
		fmt.Fprintf(out, "%s %s [%s]: %s -> %s%s %s\n", d.App, d.Version, d.Channel, before, d.Compat.Grade, note,
			strings.Join(d.Compat.Issues, "; "))
	}
}
