package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kvmukilan/livewire/internal/pcapio"
)

// lastFlagSet is the flag set of the command that is running, recorded by
// registerAllFlags. main uses it only after a failure, to suggest the option a
// mistyped flag was probably meant to be.
var lastFlagSet *flag.FlagSet

// isVersionRequest reports whether the first argument is one of the spellings
// people try before they know 'livewire version' is a command.
func isVersionRequest(name string) bool {
	switch name {
	case "--version", "-version", "-V":
		return true
	}
	return false
}

// errorHints turns a failure that is accurate but gives no next step into one
// or more follow-up lines. It never changes the error or the exit status; main
// prints the lines after the error. An empty result means the error already
// says what to do.
func errorHints(command string, args []string, err error) []string {
	if err == nil {
		return nil
	}
	if hints := flagHints(command, err.Error(), lastFlagSet); len(hints) > 0 {
		return hints
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && pathErr.Path != "" {
		if errors.Is(err, fs.ErrNotExist) {
			return missingFileHints(pathErr.Path)
		}
		switch flagNamingPath(args, pathErr.Path) {
		case "state-dir":
			if errors.Is(err, fs.ErrExist) {
				return stateDirHints(pathErr.Path)
			}
		case "", flagIn:
			if info, statErr := os.Stat(pathErr.Path); statErr == nil && info.IsDir() {
				return directoryHints(pathErr.Path)
			}
		}
	}
	switch {
	case errors.Is(err, pcapio.ErrBadMagic):
		return []string{
			"Hint: that file is not a PCAP or PCAPNG capture. Livewire reads captures saved by Wireshark, tcpdump, or 'livewire capture'.",
			"      Unpack a .gz or .zip first; export other formats from Wireshark with File > Save As > pcapng.",
		}
	case errors.Is(err, pcapio.ErrTruncated):
		return []string{"Hint: the capture ends part-way through a packet, so the copy is incomplete. Copy or export it again, then run 'livewire check <capture>'."}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		// EOF also ends a network read, so only explain it when an argument
		// really is an empty file.
		if empty := emptyFileArg(args); empty != "" {
			return []string{fmt.Sprintf("Hint: \"%s\" is empty (0 bytes), so there is nothing to read. Copy or export the capture again.", empty)}
		}
	}
	return nil
}

// flagHints explains the flag package's two terse parse failures.
func flagHints(command, message string, set *flag.FlagSet) []string {
	const undefined = "flag provided but not defined: -"
	i := strings.Index(message, undefined)
	if i < 0 {
		return nil
	}
	typed := strings.TrimSpace(message[i+len(undefined):])
	if j := strings.IndexAny(typed, " \n"); j >= 0 {
		typed = typed[:j]
	}
	var hints []string
	if set != nil && typed != "" {
		var names []string
		set.VisitAll(func(f *flag.Flag) { names = append(names, f.Name) })
		if suggestion := closestName(strings.ToLower(typed), names); suggestion != "" {
			hints = append(hints, fmt.Sprintf("Did you mean -%s?", suggestion))
		}
	}
	return append(hints, fmt.Sprintf("Run 'livewire %s -%s' to list every option this command accepts.", command, allFlagsName))
}

// missingFileHints says where Livewire looked and, when a neighbouring file has
// nearly the same name, which file was probably meant.
func missingFileHints(path string) []string {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	shownDir := dir
	if abs, err := filepath.Abs(dir); err == nil {
		shownDir = abs
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{fmt.Sprintf("Hint: the folder %s does not exist or cannot be read. Check the path, or give the full path to the file.", shownDir)}
	}
	hints := []string{fmt.Sprintf("Hint: there is no \"%s\" in %s. Check the spelling, or give the full path to the file.", base, shownDir)}
	if suggestion := closestFile(base, entries); suggestion != "" {
		hints = append(hints, fmt.Sprintf("Did you mean \"%s\"?", filepath.Join(filepath.Dir(path), suggestion)))
	}
	return hints
}

// closestFile picks the entry most likely meant by a mistyped file name: the
// same name in another letter case, the same name with the other capture
// extension, or a name within a couple of keystrokes.
func closestFile(base string, entries []fs.DirEntry) string {
	var files []string
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	for _, name := range files {
		if name != base && strings.EqualFold(name, base) {
			return name
		}
	}
	stem := strings.ToLower(strings.TrimSuffix(base, filepath.Ext(base)))
	for _, name := range files {
		ext := strings.ToLower(filepath.Ext(name))
		if isCaptureExt(ext) && strings.ToLower(strings.TrimSuffix(name, filepath.Ext(name))) == stem {
			return name
		}
	}
	lowered := make([]string, len(files))
	for i, name := range files {
		lowered[i] = strings.ToLower(name)
	}
	if match := closestName(strings.ToLower(base), lowered); match != "" {
		for i, name := range lowered {
			if name == match {
				return files[i]
			}
		}
	}
	return ""
}

func isCaptureExt(ext string) bool {
	return ext == ".pcap" || ext == ".pcapng" || ext == ".cap"
}

// directoryHints handles a folder given where a capture file was expected.
func directoryHints(path string) []string {
	hint := fmt.Sprintf("Hint: \"%s\" is a folder, not a capture file.", path)
	entries, err := os.ReadDir(path)
	if err != nil {
		return []string{hint}
	}
	for _, e := range entries {
		if !e.IsDir() && isCaptureExt(strings.ToLower(filepath.Ext(e.Name()))) {
			return []string{hint + fmt.Sprintf(" Give a capture inside it, e.g. %s", filepath.Join(path, e.Name()))}
		}
	}
	return []string{hint + " Give the path of a .pcap or .pcapng file."}
}

// stateDirHints handles a -state-dir that already exists: durable state is
// only ever started in a new directory. An existing folder may be an earlier
// run to resume; anything else is just in the way.
func stateDirHints(path string) []string {
	if info, err := os.Lstat(path); err == nil && !info.IsDir() {
		return []string{fmt.Sprintf("Hint: \"%s\" already exists and is not a folder. Give -state-dir the path of a new directory, one that does not exist yet.", path)}
	}
	return []string{
		fmt.Sprintf("Hint: the state directory \"%s\" already exists. To continue that run, use -resume %s with the same capture and replay options;", path, path),
		"      to start a new run, give -state-dir a new directory.",
	}
}

// flagNamingPath returns the name of the flag whose value in args is path, or
// "" when path appears as a positional argument or not at all. Boolean flags
// of the running command take no value, so the argument after one is
// positional.
func flagNamingPath(args []string, path string) string {
	want := filepath.Clean(path)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !isFlagArg(arg) {
			continue
		}
		name := strings.TrimLeft(arg, "-")
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			if filepath.Clean(name[eq+1:]) == want {
				return name[:eq]
			}
			continue
		}
		if isBoolFlag(name) || i+1 >= len(args) {
			continue
		}
		i++
		if filepath.Clean(args[i]) == want {
			return name
		}
	}
	return ""
}

func isBoolFlag(name string) bool {
	if lastFlagSet == nil {
		return false
	}
	f := lastFlagSet.Lookup(name)
	if f == nil {
		return false
	}
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// emptyFileArg returns the first argument that names an existing empty file.
func emptyFileArg(args []string) string {
	for _, arg := range args {
		if isFlagArg(arg) {
			continue
		}
		// #nosec G703 -- the CLI operator supplied this local path; it is only
		// inspected to explain why the command they ran failed.
		if info, err := os.Stat(arg); err == nil && info.Mode().IsRegular() && info.Size() == 0 {
			return arg
		}
	}
	return ""
}

// printErrorHints writes the follow-up lines for a failed command.
func printErrorHints(w io.Writer, command string, args []string, err error) {
	for _, line := range errorHints(command, args, err) {
		fmt.Fprintln(w, line)
	}
}
