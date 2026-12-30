// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package configdir reads a configuration directory that the agent takes as a whole.
//
// Every entry of such a directory, other than a name that starts with a dot, must be a
// file the agent reads, or the read fails; on a Kubernetes volume the entries of the
// version that ..data links to count too, and the kubelet's links to them do not. So the
// directory must not be the root of a file system: the root of an ext4 file system holds
// lost+found, which mke2fs creates and a file system check recreates. Mount a
// subdirectory of that file system there instead, or, on Kubernetes, mount a ConfigMap, a
// Secret, or a projected volume there, or set subPath in the volume mount to a
// subdirectory of the volume.
package configdir

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ErrUnexpectedEntry is returned for an entry whose name the caller does not read, or that
// resolves to something other than a regular file, such as a directory.
var ErrUnexpectedEntry = errors.New("unexpected entry")

// ErrFileSystemRoot is returned when the directory holds lost+found, which marks the
// root of a file system.
var ErrFileSystemRoot = errors.New("directory is the root of a file system")

// ErrChanged is returned when, in each of the reads [Read] makes, the symbolic links on the
// path from the directory to the one [Read] lists, ..data included, resolved differently at
// the end of the read than at its start.
var ErrChanged = errors.New("directory changed during the read")

// attempts is how many times [Read] reads a directory that changes during the read. A
// publication replaces one link, so the next read sees one whole version unless another
// publication lands during that read too. The doc comment of [Read] states the count.
const attempts = 3

// dataLink is the link through which the kubelet publishes the current version of a
// volume.
const dataLink = "..data"

// Names is the set of entry names a caller of [Read] reads.
type Names struct {
	// Match reports whether the caller reads an entry of that name.
	Match func(name string) bool
	// Description says which names Match accepts, as the end of the phrase "an entry whose
	// name", such as "ends in .json". The error for an entry Read refuses quotes it.
	Description string
}

// readlink is [os.Readlink]. A test replaces it to remove a link after the listing and
// before Read reads the link.
var readlink = os.Readlink

// emptyPathError is returned for an empty directory path.
type emptyPathError struct{}

func (emptyPathError) Error() string { return "the configuration directory path is empty" }

func (emptyPathError) Unwrap() error { return fs.ErrNotExist }

// Read returns the contents of the entries of dir, keyed by name. names says which entries
// the caller reads, and any other entry fails the whole read; names.Match and
// names.Description must both be set.
//
// Read skips every name that starts with ".". Where ..data in dir is a symbolic link, as
// at the mount point of a Kubernetes volume, Read lists and reads the directory that
// ..data links to, so the keys come from one version of the volume. Beside ..data, Read
// skips each symbolic link whose target is ..data/<the link's own name>, which the kubelet
// writes for a key, also where the version lacks that key and the link leads nowhere. Read
// reads the target of each link beside ..data right after it lists dir, before it reads
// any entry, and also skips a link that is gone by the time it reads the target: the
// kubelet removes the link to a key the new version dropped only after it replaces ..data.
// Read reads every other entry of dir as in a directory without ..data, in place of an
// entry of the same name in the version. An entry that is itself a symbolic link is
// followed when it is read, wherever it leads, outside dir included: Read trusts whoever
// can write dir as it trusts the agent's configuration.
//
// At the start of the read and again at its end, Read follows the symbolic links on the
// path from dir to the directory it lists. Where the two differ, as when the kubelet or
// git-sync publishes a new version during the read, Read discards what it read, whatever
// else went wrong, and reads dir again. After three reads that each saw a change, it fails
// with an error that wraps [ErrChanged] and says where dir resolved at the start and at
// the end of the last read. Read does not see a directory that changes under unchanged
// links: git-sync repairs a worktree that fails its check by removing it and checking it
// out again at the same path, and a read during that checkout returns the files present at
// the time, with no error.
//
// A dir that holds lost+found fails with an error that wraps [ErrFileSystemRoot], whatever
// else it holds. Read judges the other entries in name order, each by its name and by what
// it resolves to, and fails on the first it refuses, with a remedy that fits that entry.
// An entry whose name names.Match rejects, or that resolves to something other than a
// regular file, fails the read with an error that wraps [ErrUnexpectedEntry] and quotes
// names.Description. A recognized name whose symbolic link leads nowhere fails it with an
// error that names the link's target and wraps [fs.ErrNotExist]. Any other entry that
// cannot be read fails it with an error that wraps the one from the os package.
//
// A dir that does not exist or cannot be listed fails with an error that wraps the one
// from the os package, and an empty dir path with one that wraps [fs.ErrNotExist]. A
// missing dir, a ..data link that leads nowhere, and a recognized name whose link leads
// nowhere all match [fs.ErrNotExist], so a caller that has to tell a missing dir from a
// broken link inside it checks dir itself, such as with [os.Stat]. Every error names dir,
// or an entry under dir, as given.
func Read(dir string, names Names) (map[string][]byte, error) {
	// filepath.EvalSymlinks resolves "" to the working directory.
	if dir == "" {
		return nil, emptyPathError{}
	}
	d := configured(dir)
	var from, to location
	for range attempts {
		files, start, end, err := readOnce(d, names)
		if start == end {
			return files, err
		}
		from, to = start, end
	}
	return nil, fmt.Errorf("%w: in each of %d reads, the resolution of %s at the end of the read differed "+
		"from the one at its start, as when the kubelet or git-sync publishes a new version; in the last read, "+
		"%s %s at the start and %s at the end", ErrChanged, attempts, d, d, from.resolution(), to.resolution())
}

// configured is dir as the operator configured it, which every error of Read names, and
// to which Read joins no name. filepath.Join would clean alias/.. in dir to the directory
// that holds alias, while the kernel follows alias first, so Read resolves dir with
// filepath.EvalSymlinks and opens every entry from the result.
type configured string

// entry returns the path of the entry name under d as configured: d, a separator unless d
// ends in one, and name, with nothing cleaned.
func (d configured) entry(name string) string {
	if strings.HasSuffix(string(d), string(filepath.Separator)) {
		return string(d) + name
	}
	return string(d) + string(filepath.Separator) + name
}

// readOnce reads d once, and returns where d resolved at the start of the read and at its
// end. Where the two differ, the files and the error describe no single version.
func readOnce(d configured, names Names) (files map[string][]byte, start, end location, err error) {
	start, entries, err := locate(d)
	switch {
	case slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == "lost+found" }):
		err = fmt.Errorf("%w: %s holds lost+found; mount a subdirectory of that file system at %s instead, "+
			"or, on Kubernetes, mount a ConfigMap, a Secret, or a projected volume there, or set subPath in "+
			"the volume mount to a subdirectory of the volume", ErrFileSystemRoot, d, d)
	case err == nil:
		files, err = readLocation(d, start, entries, names)
	}
	// The kubelet and git-sync publish a version by replacing a link, and remove the old
	// version only after that, so a directory that a link still leads to at the end of the
	// read was whole for the entire read; git-sync's repair of a worktree, which Read's doc
	// comment names, is the exception. A version removed during the read can make the
	// listing miss files without any call failing, and only this check sees it. A location
	// that locate could not resolve is the zero value, so a resolution that fails at one
	// end of the read and succeeds at the other differs too.
	end, _, _ = locate(d)
	return files, start, end, err
}

// location is where Read finds the files of a directory. The zero value stands for a
// directory locate could not resolve.
type location struct {
	// base is the directory with its links resolved.
	base string
	// keysDir is the directory Read reads the keys from: the version ..data in base links
	// to, or base where it holds no ..data link.
	keysDir string
	// viaDataLink is set where keysDir is the version ..data links to, which Read lists
	// besides base.
	viaDataLink bool
}

// resolution completes the sentence "dir ... at the start" or "dir ... at the end" of the
// [ErrChanged] text: "resolved to" and the directory Read lists, or "did not resolve" for
// the zero value.
func (l location) resolution() string {
	if l.keysDir == "" {
		return "did not resolve"
	}
	return "resolved to " + l.keysDir
}

// locate returns where Read finds the files of d, and the entries of base, the directory
// filepath.EvalSymlinks resolves d to, whenever it could list base.
func locate(d configured) (location, []os.DirEntry, error) {
	base, err := filepath.EvalSymlinks(string(d))
	if err != nil {
		return location{}, nil, asConfigured(err, string(d))
	}
	entries, err := os.ReadDir(base) //nolint:forbidigo // this package is the reader the rule points to
	if err != nil {
		return location{}, nil, asConfigured(err, string(d))
	}
	isDataLink := func(e os.DirEntry) bool { return e.Name() == dataLink && e.Type()&os.ModeSymlink != 0 }
	if !slices.ContainsFunc(entries, isDataLink) {
		return location{base: base, keysDir: base}, entries, nil
	}
	keysDir, err := filepath.EvalSymlinks(filepath.Join(base, dataLink))
	if err != nil {
		return location{}, entries, asConfigured(err, d.entry(dataLink))
	}
	return location{base: base, keysDir: keysDir, viaDataLink: true}, entries, nil
}

// readLocation reads the entries of loc, one name at a time in name order. entries is the
// listing of loc.base. Where loc.viaDataLink is set, readLocation also lists loc.keysDir,
// and an entry of base takes the place of the version's entry of the same name unless it
// is the kubelet's link to a key.
func readLocation(d configured, loc location, entries []os.DirEntry, names Names) (map[string][]byte, error) {
	// paths holds the path Read reads for each name it judges.
	paths := make(map[string]string, len(entries))
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		// The kubelet's link to a key is recognized and skipped here, once, rather than when Read reaches
		// its name: the kubelet removes the link to a key the new version dropped after it
		// replaces ..data, so the link can be gone by then. A link that is gone already,
		// between the listing and readlink, is such a link too.
		if loc.viaDataLink && e.Type()&os.ModeSymlink != 0 {
			target, err := readlink(filepath.Join(loc.base, name))
			if errors.Is(err, fs.ErrNotExist) || target == filepath.Join(dataLink, name) {
				continue
			}
		}
		paths[name] = filepath.Join(loc.base, name)
	}
	if loc.viaDataLink {
		version, err := os.ReadDir(loc.keysDir) //nolint:forbidigo // this package is the reader the rule points to
		if err != nil {
			return nil, asConfigured(err, string(d))
		}
		for _, e := range version {
			name := e.Name()
			if _, beside := paths[name]; !beside && !strings.HasPrefix(name, ".") {
				paths[name] = filepath.Join(loc.keysDir, name)
			}
		}
	}
	files := make(map[string][]byte, len(paths))
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		if err := judge(paths[name], name, names).refusal(d, names.Description); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(paths[name])
		if err != nil {
			return nil, asConfigured(err, d.entry(name))
		}
		files[name] = data
	}
	return files, nil
}

// entry is what Read learns of one entry before it reads it: whether the caller reads its
// name, and what its path resolves to.
type entry struct {
	name string
	// recognized is what names.Match returned for name.
	recognized bool
	kind       entryKind
	// target is the target of a symbolic link that leads nowhere.
	target string
	// statErr is the error of os.Stat for a dangling or unreadable entry.
	statErr error
}

// entryKind is what the path of an entry resolves to.
type entryKind int

const (
	// The zero value is none of the kinds, so an entry judge did not classify is refused.
	_ entryKind = iota
	// regularFile is a regular file, or a symbolic link that resolves to one.
	regularFile
	// notRegular is a directory or another file that is not regular, or a symbolic link
	// that resolves to one.
	notRegular
	// dangling is a symbolic link whose target does not exist.
	dangling
	// unreadable is a path os.Stat fails on otherwise, such as a link that loops or an
	// entry removed during the read.
	unreadable
)

// judge classifies the entry name, which Read opens at path: whether names.Match accepts
// name, and what os.Stat of path resolves to.
func judge(path, name string, names Names) entry {
	e := entry{name: name, recognized: names.Match(name)}
	info, err := os.Stat(path)
	switch {
	case err == nil && info.Mode().IsRegular():
		e.kind = regularFile
	case err == nil:
		e.kind = notRegular
	default:
		e.kind, e.statErr = unreadable, err
		if target, linkErr := os.Readlink(path); linkErr == nil && errors.Is(err, fs.ErrNotExist) {
			e.kind, e.target = dangling, target
		}
	}
	return e
}

// refusal returns nil for an entry Read reads, and otherwise the error that refuses it,
// naming it under d. description is names.Description.
func (e entry) refusal(d configured, description string) error {
	if e.recognized && e.kind == regularFile {
		return nil
	}
	reads := fmt.Sprintf("the agent reads an entry whose name %s and that is a regular file or a symbolic "+
		"link to one, and skips a name that starts with a dot", description)
	source := fmt.Sprintf("%s or the source that provides it, such as a ConfigMap, a Secret, or a Git "+
		"repository", d)
	path := d.entry(e.name)
	switch {
	case e.kind == regularFile:
		return fmt.Errorf("%w: %s is not a file the agent reads; %s; rename %s to a name the agent reads, or "+
			"remove it, in %s", ErrUnexpectedEntry, path, reads, e.name, source)
	case !e.recognized:
		return fmt.Errorf("%w: %s is not a file the agent reads; %s; remove %s from %s", ErrUnexpectedEntry,
			path, reads, e.name, source)
	case e.kind == notRegular:
		return fmt.Errorf("%w: %s is not a regular file; %s; replace %s with a regular file or a symbolic "+
			"link to one, or remove it, in %s", ErrUnexpectedEntry, path, reads, e.name, source)
	case e.kind == dangling:
		cause := e.statErr
		var pathErr *fs.PathError
		if errors.As(cause, &pathErr) {
			cause = pathErr.Err
		}
		return fmt.Errorf("%s is a symbolic link to %s, which leads to no file (%w); %s; point the link at a "+
			"regular file, or remove %s, in %s", path, e.target, cause, reads, e.name, source)
	default:
		return asConfigured(e.statErr, path)
	}
}

// asConfigured prefixes err, an error from the os package, with path, the file it is
// about as the operator configured it, unless err already names that path.
func asConfigured(err error, path string) error {
	var pe *fs.PathError
	if errors.As(err, &pe) && pe.Path == path {
		return err
	}
	return fmt.Errorf("%s: %w", path, err)
}
