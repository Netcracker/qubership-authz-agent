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

package configdir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func isJSON(name string) bool { return strings.HasSuffix(name, ".json") }

// jsonNamesCalling returns Names whose Match is match and whose Description is "ends in .json".
func jsonNamesCalling(match func(name string) bool) Names {
	return Names{Match: match, Description: "ends in .json"}
}

var jsonNames = jsonNamesCalling(isJSON)

// readsText is the clause of every unexpected-entry text that says which entries jsonNames
// makes Read read and skip.
const readsText = "the agent reads an entry whose name ends in .json and that is a regular file or a " +
	"symbolic link to one, and skips a name that starts with a dot"

// renameText returns the error text for an entry that jsonNames rejects and that is a
// regular file or a symbolic link to one: path names the entry under dir, and name is its
// base name.
func renameText(path, name, dir string) string {
	return "unexpected entry: " + path + " is not a file the agent reads; " + readsText + "; rename " + name +
		" to a name the agent reads, or remove it, in " + dir + " or the source that provides it, such as a " +
		"ConfigMap, a Secret, or a Git repository"
}

// removeText returns the error text for an entry that jsonNames rejects and that is not a
// regular file or a symbolic link to one.
func removeText(path, name, dir string) string {
	return "unexpected entry: " + path + " is not a file the agent reads; " + readsText + "; remove " + name +
		" from " + dir + " or the source that provides it, such as a ConfigMap, a Secret, or a Git repository"
}

// replaceText returns the error text for an entry that jsonNames accepts and that is
// neither a regular file nor a symbolic link to one, such as a directory.
func replaceText(path, name, dir string) string {
	return "unexpected entry: " + path + " is not a regular file; " + readsText + "; replace " + name +
		" with a regular file or a symbolic link to one, or remove it, in " + dir + " or the source that " +
		"provides it, such as a ConfigMap, a Secret, or a Git repository"
}

// danglingText returns the error text for an entry that jsonNames accepts and that is a
// symbolic link to target, a path that does not exist.
func danglingText(path, name, dir, target string) string {
	return path + " is a symbolic link to " + target + ", which leads to no file (no such file or directory); " +
		readsText + "; point the link at a regular file, or remove " + name + ", in " + dir + " or the source " +
		"that provides it, such as a ConfigMap, a Secret, or a Git repository"
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// kubeletVolume gives dir the layout the kubelet writes for a ConfigMap, a Secret, or a
// projected volume, with no keys yet: ..data links to an empty timestamped version
// directory. It returns the version directory, where the files of the keys go.
func kubeletVolume(t *testing.T, dir string) string {
	t.Helper()
	ts := filepath.Join(dir, "..2026_11_30_12_00_00.000000001")
	mkdir(t, ts)
	symlink(t, filepath.Base(ts), filepath.Join(dir, "..data"))
	return ts
}

// volumeSubdirectory returns dir, the subdirectory sub of the Kubernetes volume vol, which
// vol links to through its ..data, as the kubelet links a key. sub holds a.json with "A1".
func volumeSubdirectory(t *testing.T) (dir, vol string) {
	t.Helper()
	vol = t.TempDir()
	ts := kubeletVolume(t, vol)
	mkdir(t, filepath.Join(ts, "sub"))
	writeFile(t, filepath.Join(ts, "sub", "a.json"), "A1")
	symlink(t, filepath.Join("..data", "sub"), filepath.Join(vol, "sub"))
	return filepath.Join(vol, "sub"), vol
}

// gitSyncLink returns dir, the link cur in root to the directory v1, the layout git-sync
// keeps. v1 holds a.json with "A1".
func gitSyncLink(t *testing.T) (dir, root string) {
	t.Helper()
	root = t.TempDir()
	mkdir(t, filepath.Join(root, "v1"))
	writeFile(t, filepath.Join(root, "v1", "a.json"), "A1")
	symlink(t, "v1", filepath.Join(root, "cur"))
	return filepath.Join(root, "cur"), root
}

// throughDotDot returns dir, the path lexical/alias/.. in a new directory lexical whose
// alias links to a new hidden child of physical. The kernel resolves dir to physical, and
// filepath.Clean to lexical.
func throughDotDot(t *testing.T, physical string) (dir, lexical string) {
	t.Helper()
	mkdir(t, filepath.Join(physical, ".child"))
	lexical = t.TempDir()
	symlink(t, filepath.Join(physical, ".child"), filepath.Join(lexical, "alias"))
	return lexical + "/alias/..", lexical
}

// The layout is the one the kubelet writes for a ConfigMap with the keys a.json and
// b.json: the files live in a timestamped directory, ..data links to it, and each key
// links through ..data.
func TestReadReturnsTheKeysOfAKubernetesVolume(t *testing.T) {
	dir := t.TempDir()
	ts := kubeletVolume(t, dir)
	writeFile(t, filepath.Join(ts, "a.json"), "A")
	writeFile(t, filepath.Join(ts, "b.json"), "B")
	symlink(t, "..data/a.json", filepath.Join(dir, "a.json"))
	symlink(t, "..data/b.json", filepath.Join(dir, "b.json"))

	got, err := Read(dir, jsonNames)
	if err != nil {
		t.Fatalf("Read() error = %v, want nil", err)
	}
	if len(got) != 2 || string(got["a.json"]) != "A" || string(got["b.json"]) != "B" {
		t.Errorf("Read() = %q, want map[a.json:A b.json:B]", got)
	}
}

// The kubelet has renamed a link to the new version over ..data and has not yet linked
// its new key b.json at the top level.
func TestReadTakesTheKeysOfTheVersionThatDataLinksTo(t *testing.T) {
	dir := t.TempDir()
	ts := kubeletVolume(t, dir)
	writeFile(t, filepath.Join(ts, "a.json"), "A2")
	writeFile(t, filepath.Join(ts, "b.json"), "B2")
	symlink(t, "..data/a.json", filepath.Join(dir, "a.json"))

	got, err := Read(dir, jsonNames)
	if err != nil {
		t.Fatalf("Read() error = %v, want nil", err)
	}
	if len(got) != 2 || string(got["a.json"]) != "A2" || string(got["b.json"]) != "B2" {
		t.Errorf("Read() = %q, want map[a.json:A2 b.json:B2]", got)
	}
}

// publishOnCalls returns a match that, on each of its first n calls, publishes a new
// version the way the kubelet and git-sync do. It writes the version into a new directory
// of parent, with a.json at sub holding "A" and the version number, renames a link to that
// directory over parent/link, and with removeOld then removes the directory the link led
// to. The first call publishes version 2. match runs between the listing and the reads, so
// each publication lands during a read.
func publishOnCalls(t *testing.T, parent, link, sub string, n int, removeOld bool) func(string) bool {
	published := 0
	return func(name string) bool {
		if published < n {
			published++
			version := published + 1
			ts := filepath.Join(parent, fmt.Sprintf("..2026_11_30_12_00_00.%09d", version))
			if err := os.MkdirAll(filepath.Join(ts, sub), 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(ts, sub, "a.json"), fmt.Sprintf("A%d", version))
			linkPath := filepath.Join(parent, link)
			old, err := os.Readlink(linkPath)
			if err != nil {
				t.Fatal(err)
			}
			symlink(t, filepath.Base(ts), linkPath+"_tmp")
			if err := os.Rename(linkPath+"_tmp", linkPath); err != nil {
				t.Fatal(err)
			}
			if removeOld {
				if !filepath.IsAbs(old) {
					old = filepath.Join(parent, old)
				}
				if err := os.RemoveAll(old); err != nil {
					t.Fatal(err)
				}
			}
		}
		return isJSON(name)
	}
}

// publishedLayout is a directory whose version a link on the path to it selects:
// version 1 holds a.json with "A1", and publishOnCalls(t, parent, link, sub, ...)
// publishes the next one.
type publishedLayout struct {
	name string
	// build returns dir, the path Read is given, and where publishOnCalls publishes.
	build func(t *testing.T) (dir, parent, link, sub string)
}

var publishedLayouts = []publishedLayout{
	{"Kubernetes volume", func(t *testing.T) (string, string, string, string) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(kubeletVolume(t, dir), "a.json"), "A1")
		return dir, dir, "..data", ""
	}},
	{"subdirectory of a volume", func(t *testing.T) (string, string, string, string) {
		dir, vol := volumeSubdirectory(t)
		return dir, vol, "..data", "sub"
	}},
	{"dir is a link git-sync replaces", func(t *testing.T) (string, string, string, string) {
		dir, root := gitSyncLink(t)
		return dir, root, "cur", ""
	}},
	{"dir is alias/.. over a volume", func(t *testing.T) (string, string, string, string) {
		physical := t.TempDir()
		writeFile(t, filepath.Join(kubeletVolume(t, physical), "a.json"), "A1")
		dir, _ := throughDotDot(t, physical)
		return dir, physical, "..data", ""
	}},
}

func TestReadRereadsADirectoryWhoseLinkWasReplacedDuringTheRead(t *testing.T) {
	for _, layout := range publishedLayouts {
		for _, old := range []struct {
			name   string
			remove bool
		}{{"old version left whole", false}, {"old version removed", true}} {
			for _, pubs := range []struct {
				name string
				n    int
			}{{"one publication", 1}, {"a publication during every read but the last", attempts - 1}} {
				t.Run(layout.name+", "+old.name+", "+pubs.name, func(t *testing.T) {
					dir, parent, link, sub := layout.build(t)

					got, err := Read(dir, jsonNamesCalling(publishOnCalls(t, parent, link, sub, pubs.n, old.remove)))
					want := fmt.Sprintf("A%d", pubs.n+1)
					if err != nil || len(got) != 1 || string(got["a.json"]) != want {
						t.Errorf("Read(%s) = %q, %v, want map[a.json:%s] from the last version and nil", dir, got, err, want)
					}
				})
			}
		}
	}
}

func TestReadRefusesADirectoryThatChangesDuringEveryRead(t *testing.T) {
	for _, layout := range publishedLayouts {
		for _, old := range []struct {
			name   string
			remove bool
		}{{"old version left whole", false}, {"old version removed", true}} {
			t.Run(layout.name+", "+old.name, func(t *testing.T) {
				dir, parent, link, sub := layout.build(t)
				resolvedParent, err := filepath.EvalSymlinks(parent)
				if err != nil {
					t.Fatal(err)
				}

				got, err := Read(dir, jsonNamesCalling(publishOnCalls(t, parent, link, sub, attempts, old.remove)))
				// The third read starts at version 3, and its match publishes version 4.
				want := "directory changed during the read: in each of 3 reads, the resolution of " + dir +
					" at the end of the read differed from the one at its start, as when the kubelet or " +
					"git-sync publishes a new version; in the last read, " + dir + " resolved to " +
					filepath.Join(resolvedParent, "..2026_11_30_12_00_00.000000003", sub) + " at the start and " +
					"resolved to " + filepath.Join(resolvedParent, "..2026_11_30_12_00_00.000000004", sub) +
					" at the end"
				if !errors.Is(err, ErrChanged) || err.Error() != want {
					t.Errorf("Read() = %q, %v, want ErrChanged with the text %q", got, err, want)
				}
			})
		}
	}
}

// linkNowhere returns a match that accepts the names jsonNames accepts and, on each call,
// renames a link to a missing directory over link.
func linkNowhere(t *testing.T, link string) func(string) bool {
	return func(name string) bool {
		symlink(t, "..2026_11_30_12_00_00.999999999", link+"_tmp")
		if err := os.Rename(link+"_tmp", link); err != nil {
			t.Fatal(err)
		}
		return isJSON(name)
	}
}

// The second read fails to resolve dir at its start, as the first failed at its end, so it
// reports that failure rather than the files of the version the link left.
func TestReadRereadsADirectoryWhoseLinkLeadsNowhereAtTheEndOfTheRead(t *testing.T) {
	t.Run("dir is a link git-sync replaces", func(t *testing.T) {
		dir, _ := gitSyncLink(t)

		got, err := Read(dir, jsonNamesCalling(linkNowhere(t, dir)))
		want := dir + ": "
		if !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("Read() = %q, %v, want fs.ErrNotExist starting with %q", got, err, want)
		}
	})
	t.Run("Kubernetes volume", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(kubeletVolume(t, dir), "a.json"), "A1")

		got, err := Read(dir, jsonNamesCalling(linkNowhere(t, filepath.Join(dir, "..data"))))
		want := dir + "/..data"
		if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), want) {
			t.Errorf("Read() = %q, %v, want fs.ErrNotExist naming %s", got, err, want)
		}
	})
}

func TestReadNamesALinkThatLeadsNowhereAtTheEndOfTheLastRead(t *testing.T) {
	dir, root := gitSyncLink(t)
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	publish := publishOnCalls(t, root, "cur", "", attempts-1, false)
	nowhere := linkNowhere(t, dir)
	calls := 0
	match := func(name string) bool {
		calls++
		if calls < attempts {
			return publish(name)
		}
		return nowhere(name)
	}

	got, err := Read(dir, jsonNamesCalling(match))
	want := "directory changed during the read: in each of 3 reads, the resolution of " + dir + " at the end " +
		"of the read differed from the one at its start, as when the kubelet or git-sync publishes a new " +
		"version; in the last read, " + dir + " resolved to " +
		filepath.Join(resolvedRoot, "..2026_11_30_12_00_00.000000003") + " at the start and did not resolve at the end"
	if !errors.Is(err, ErrChanged) || err.Error() != want {
		t.Errorf("Read() = %q, %v, want ErrChanged with the text %q", got, err, want)
	}
}

// The second read finds no ..data and reads the top level, where the key's link now leads
// nowhere.
func TestReadRereadsAVolumeWhoseDataLinkWasRemovedDuringTheRead(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(kubeletVolume(t, dir), "a.json"), "A")
	symlink(t, "..data/a.json", filepath.Join(dir, "a.json"))
	removeDataLink := func(name string) bool {
		if err := os.Remove(filepath.Join(dir, "..data")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		return isJSON(name)
	}

	got, err := Read(dir, jsonNamesCalling(removeDataLink))
	want := danglingText(dir+"/a.json", "a.json", dir, "..data/a.json")
	if !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
		t.Errorf("Read() = %q, %v, want fs.ErrNotExist with the text %q rather than the removed version",
			got, err, want)
	}
}

// volumeWithKey returns a directory with the layout the kubelet writes for a volume with
// the key a.json, which holds "A".
func volumeWithKey(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(kubeletVolume(t, dir), "a.json"), "A")
	symlink(t, "..data/a.json", filepath.Join(dir, "a.json"))
	return dir
}

// The kubelet removes the link beside ..data to a key the new version dropped only after
// it replaces ..data.
func TestReadSkipsTheLinkToAKeyTheVersionLacks(t *testing.T) {
	t.Run("link in place", func(t *testing.T) {
		dir := volumeWithKey(t)
		symlink(t, "..data/removed.json", filepath.Join(dir, "removed.json"))
		writeFile(t, filepath.Join(dir, "..data", "z.json"), "Z")
		symlink(t, "..data/z.json", filepath.Join(dir, "z.json"))

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 2 || string(got["a.json"]) != "A" || string(got["z.json"]) != "Z" {
			t.Errorf("Read() = %q, %v, want map[a.json:A z.json:Z] and nil", got, err)
		}
	})
	// a.json sorts before removed.json, so the link is gone after the listing and before
	// Read reaches it.
	t.Run("link removed during the read", func(t *testing.T) {
		dir := volumeWithKey(t)
		removed := filepath.Join(dir, "removed.json")
		symlink(t, "..data/removed.json", removed)
		removeLink := func(name string) bool {
			if err := os.Remove(removed); err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			return isJSON(name)
		}

		got, err := Read(dir, jsonNamesCalling(removeLink))
		if err != nil || len(got) != 1 || string(got["a.json"]) != "A" {
			t.Errorf("Read() = %q, %v, want map[a.json:A] and nil", got, err)
		}
	})
}

// The kubelet's link to a key, gone by the time Read reaches its name, does not hide that
// key in the version.
func TestReadReadsAKeyWhoseLinkIsRemovedDuringTheRead(t *testing.T) {
	dir := volumeWithKey(t)
	writeFile(t, filepath.Join(dir, "..data", "k.json"), "K")
	link := filepath.Join(dir, "k.json")
	symlink(t, "..data/k.json", link)
	removeLink := func(name string) bool {
		if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		return isJSON(name)
	}

	got, err := Read(dir, jsonNamesCalling(removeLink))
	if err != nil || len(got) != 2 || string(got["a.json"]) != "A" || string(got["k.json"]) != "K" {
		t.Errorf("Read() = %q, %v, want map[a.json:A k.json:K] and nil", got, err)
	}
}

// Beside ..data the kubelet writes only links of the form <name> -> ..data/<name>; Read
// takes any other entry there for one the operator added.
func TestReadReadsAnEntryBesideTheDataLinkAsInADirectoryWithoutIt(t *testing.T) {
	t.Run("a regular file the caller does not recognize", func(t *testing.T) {
		dir := volumeWithKey(t)
		writeFile(t, filepath.Join(dir, "notes.txt"), "x")

		_, err := Read(dir, jsonNames)
		want := renameText(filepath.Join(dir, "notes.txt"), "notes.txt", dir)
		if !errors.Is(err, ErrUnexpectedEntry) || err.Error() != want {
			t.Errorf("Read() error = %v, want ErrUnexpectedEntry with the text %q", err, want)
		}
	})
	t.Run("a regular file the caller recognizes", func(t *testing.T) {
		dir := volumeWithKey(t)
		writeFile(t, filepath.Join(dir, "b.json"), "B")

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 2 || string(got["a.json"]) != "A" || string(got["b.json"]) != "B" {
			t.Errorf("Read() = %q, %v, want map[a.json:A b.json:B] and nil", got, err)
		}
	})
	t.Run("a regular file in place of the link to a key", func(t *testing.T) {
		dir := volumeWithKey(t)
		if err := os.Remove(filepath.Join(dir, "a.json")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "a.json"), "edited")

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 1 || string(got["a.json"]) != "edited" {
			t.Errorf("Read() = %q, %v, want map[a.json:edited] from the file beside ..data and nil", got, err)
		}
	})
	t.Run("a link to a key of another name", func(t *testing.T) {
		dir := volumeWithKey(t)
		symlink(t, "..data/a.json", filepath.Join(dir, "c.json"))

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 2 || string(got["a.json"]) != "A" || string(got["c.json"]) != "A" {
			t.Errorf("Read() = %q, %v, want map[a.json:A c.json:A] and nil", got, err)
		}
	})
	t.Run("a link to a file outside dir in place of the link to a key", func(t *testing.T) {
		dir := volumeWithKey(t)
		override := filepath.Join(t.TempDir(), "override.json")
		writeFile(t, override, "edited")
		if err := os.Remove(filepath.Join(dir, "a.json")); err != nil {
			t.Fatal(err)
		}
		symlink(t, override, filepath.Join(dir, "a.json"))

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 1 || string(got["a.json"]) != "edited" {
			t.Errorf("Read() = %q, %v, want map[a.json:edited] from the link beside ..data and nil", got, err)
		}
	})
	t.Run("a link to another key in place of the link to a key", func(t *testing.T) {
		dir := volumeWithKey(t)
		writeFile(t, filepath.Join(dir, "..data", "b.json"), "B")
		if err := os.Remove(filepath.Join(dir, "a.json")); err != nil {
			t.Fatal(err)
		}
		symlink(t, "..data/b.json", filepath.Join(dir, "a.json"))

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 2 || string(got["a.json"]) != "B" || string(got["b.json"]) != "B" {
			t.Errorf("Read() = %q, %v, want map[a.json:B b.json:B] and nil", got, err)
		}
	})
	t.Run("a link that leads nowhere outside ..data", func(t *testing.T) {
		dir := volumeWithKey(t)
		target := "..2026_11_30_11_00_00.000000000/gone.json"
		symlink(t, target, filepath.Join(dir, "gone.json"))

		got, err := Read(dir, jsonNames)
		want := danglingText(filepath.Join(dir, "gone.json"), "gone.json", dir, target)
		if !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
			t.Errorf("Read() = %q, %v, want fs.ErrNotExist with the text %q", got, err, want)
		}
	})
}

// readlinkAfter makes Read call before, then os.Readlink, wherever it reads a link beside
// ..data, until the test ends.
func readlinkAfter(t *testing.T, before func(path string)) {
	t.Helper()
	t.Cleanup(func() { readlink = os.Readlink })
	readlink = func(path string) (string, error) {
		before(path)
		return os.Readlink(path)
	}
}

// The kubelet replaces ..data and only then removes the link to a key the new version
// dropped, so the listing can show a link that is gone when Read reads it.
func TestReadSkipsALinkRemovedBetweenTheListingAndItsReadlink(t *testing.T) {
	dir := volumeWithKey(t)
	removed := filepath.Join(dir, "removed.json")
	symlink(t, "..data/removed.json", removed)
	readlinkAfter(t, func(path string) {
		if path == removed {
			if err := os.Remove(removed); err != nil {
				t.Fatal(err)
			}
		}
	})

	got, err := Read(dir, jsonNames)
	if err != nil || len(got) != 1 || string(got["a.json"]) != "A" {
		t.Errorf("Read() = %q, %v, want map[a.json:A] and nil", got, err)
	}
}

// Only a link is skipped when it is gone before Read reads it; a regular file removed at
// that point fails the read.
func TestReadFailsOnARegularFileRemovedBetweenTheListingAndTheReadlinkOfALink(t *testing.T) {
	dir := volumeWithKey(t)
	file := filepath.Join(dir, "b.json")
	writeFile(t, file, "B")
	// Read reads the target of every link in dir before it reads any entry, so b.json is
	// gone by the time Read reads it.
	readlinkAfter(t, func(string) {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	})

	got, err := Read(dir, jsonNames)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), file) {
		t.Errorf("Read() = %q, %v, want fs.ErrNotExist naming %s", got, err, file)
	}
}

// Beside ..data, the read does not fail when the kubelet's link to a key is removed during
// it, or when any link is removed before Read reads its target. Any other entry removed
// during the read fails it, as in a directory without ..data.
func TestReadFailsOnAnEntryBesideTheDataLinkRemovedDuringTheRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, path string)
	}{
		{"a regular file", func(t *testing.T, path string) { writeFile(t, path, "B") }},
		{"a link to a key of another name", func(t *testing.T, path string) { symlink(t, "..data/a.json", path) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := volumeWithKey(t)
			entry := filepath.Join(dir, "b.json")
			tc.make(t, entry)
			// a.json sorts before b.json, so b.json is gone after the listing and before
			// Read reaches it.
			removeEntry := func(name string) bool {
				if err := os.Remove(entry); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
				return isJSON(name)
			}

			got, err := Read(dir, jsonNamesCalling(removeEntry))
			if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), entry) {
				t.Errorf("Read() = %q, %v, want fs.ErrNotExist naming %s", got, err, entry)
			}
		})
	}
}

func TestReadFollowsAnAbsoluteDataLink(t *testing.T) {
	dir := t.TempDir()
	ts := filepath.Join(dir, "..2026_11_30_12_00_00.000000001")
	mkdir(t, ts)
	writeFile(t, filepath.Join(ts, "a.json"), "A")
	symlink(t, ts, filepath.Join(dir, "..data"))

	got, err := Read(dir, jsonNames)
	if err != nil {
		t.Fatalf("Read() error = %v, want nil", err)
	}
	if len(got) != 1 || string(got["a.json"]) != "A" {
		t.Errorf("Read() = %q, want map[a.json:A]", got)
	}
}

// A relative target is resolved from the directory that holds ..data, also when dir
// is a link to that directory from elsewhere.
func TestReadFollowsARelativeDataLinkInADirectoryReachedThroughALink(t *testing.T) {
	physical := t.TempDir()
	config := filepath.Join(physical, "config")
	mkdir(t, config)
	mkdir(t, filepath.Join(physical, "version"))
	writeFile(t, filepath.Join(physical, "version", "a.json"), "A")
	symlink(t, "../version", filepath.Join(config, "..data"))
	elsewhere := t.TempDir()
	mkdir(t, filepath.Join(elsewhere, "version"))
	writeFile(t, filepath.Join(elsewhere, "version", "a.json"), "wrong")
	alias := filepath.Join(elsewhere, "alias")
	symlink(t, config, alias)

	got, err := Read(alias, jsonNames)
	if err != nil {
		t.Fatalf("Read() error = %v, want nil", err)
	}
	if len(got) != 1 || string(got["a.json"]) != "A" {
		t.Errorf("Read() = %q, want map[a.json:A] from the version ..data links to", got)
	}
}

// dir names the directory the kernel reaches, also when a .. in it follows a link:
// alias/.. is the parent of the link's target, not the directory that holds alias.
func TestReadResolvesADotDotAfterALinkInDir(t *testing.T) {
	t.Run("plain directory", func(t *testing.T) {
		physical := t.TempDir()
		writeFile(t, filepath.Join(physical, "a.json"), "A")
		dir, lexical := throughDotDot(t, physical)
		writeFile(t, filepath.Join(lexical, "a.json"), "wrong")

		got, err := Read(dir, jsonNames)
		if err != nil {
			t.Fatalf("Read() error = %v, want nil", err)
		}
		if len(got) != 1 || string(got["a.json"]) != "A" {
			t.Errorf("Read() = %q, want map[a.json:A] from the parent of the link's target", got)
		}
	})
	t.Run("Kubernetes volume", func(t *testing.T) {
		physical := t.TempDir()
		writeFile(t, filepath.Join(kubeletVolume(t, physical), "a.json"), "A")
		dir, lexical := throughDotDot(t, physical)
		writeFile(t, filepath.Join(lexical, "a.json"), "wrong")

		got, err := Read(dir, jsonNames)
		if err != nil {
			t.Fatalf("Read() error = %v, want nil", err)
		}
		if len(got) != 1 || string(got["a.json"]) != "A" {
			t.Errorf("Read() = %q, want map[a.json:A] from the version ..data links to", got)
		}
	})
}

// Only a link named ..data stands for a published version; a directory of that name is
// one more hidden entry.
func TestReadIgnoresADataEntryThatIsNotALink(t *testing.T) {
	dir := t.TempDir()
	mkdir(t, filepath.Join(dir, "..data"))
	writeFile(t, filepath.Join(dir, "..data", "b.json"), "B")
	writeFile(t, filepath.Join(dir, "a.json"), "A")

	got, err := Read(dir, jsonNames)
	if err != nil {
		t.Fatalf("Read() error = %v, want nil", err)
	}
	if len(got) != 1 || string(got["a.json"]) != "A" {
		t.Errorf("Read() = %q, want map[a.json:A]", got)
	}
}

func TestReadReportsADataLinkThatLeadsNowhere(t *testing.T) {
	dir := t.TempDir()
	symlink(t, "..2026_11_30_12_00_00.000000001", filepath.Join(dir, "..data"))

	got, err := Read(dir, jsonNames)
	want := dir + "/..data"
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), want) {
		t.Errorf("Read() = %q, %v, want fs.ErrNotExist naming %s", got, err, want)
	}
}

func TestReadReportsADataLinkItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a link whatever the mode of its directory")
	}
	dir := t.TempDir()
	ts := kubeletVolume(t, dir)
	writeFile(t, filepath.Join(ts, "a.json"), "A")
	// Without search permission os.ReadDir still lists dir, and resolving ..data
	// fails.
	if err := os.Chmod(dir, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	got, err := Read(dir, jsonNames)
	want := dir + "/..data"
	if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), want) {
		t.Errorf("Read() = %q, %v, want fs.ErrPermission naming %s rather than an empty read of the top level",
			got, err, want)
	}
}

func TestReadReportsAVersionItCannotList(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists a directory whatever its mode")
	}
	dir := t.TempDir()
	ts := kubeletVolume(t, dir)
	writeFile(t, filepath.Join(ts, "a.json"), "A")
	if err := os.Chmod(ts, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ts, 0o700) })

	got, err := Read(dir, jsonNames)
	want := dir + ": "
	if !errors.Is(err, fs.ErrPermission) || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("Read() = %q, %v, want fs.ErrPermission starting with %q rather than an empty version",
			got, err, want)
	}
}

func TestReadReturnsNothingForAnEmptyDirectory(t *testing.T) {
	got, err := Read(t.TempDir(), jsonNames)
	if err != nil || len(got) != 0 {
		t.Errorf("Read() = %q, %v, want an empty map and nil", got, err)
	}
}

func TestReadSkipsAHiddenName(t *testing.T) {
	t.Run("a name the caller does not recognize", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, ".editor-swap"), "x")
		writeFile(t, filepath.Join(dir, "a.json"), "A")

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 1 || string(got["a.json"]) != "A" {
			t.Errorf("Read() = %q, %v, want map[a.json:A] and nil", got, err)
		}
	})
	t.Run("a name in the version ..data links to", func(t *testing.T) {
		dir := volumeWithKey(t)
		writeFile(t, filepath.Join(dir, "..data", ".editor-swap"), "x")

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 1 || string(got["a.json"]) != "A" {
			t.Errorf("Read() = %q, %v, want map[a.json:A] and nil", got, err)
		}
	})
	// An editor such as Emacs leaves a lock link that leads nowhere beside the file it edits.
	t.Run("a name the caller recognizes", func(t *testing.T) {
		dir := t.TempDir()
		symlink(t, "user@host.1234:1700000000", filepath.Join(dir, ".#a.json"))
		writeFile(t, filepath.Join(dir, "a.json"), "A")

		got, err := Read(dir, jsonNames)
		if err != nil || len(got) != 1 || string(got["a.json"]) != "A" {
			t.Errorf("Read() = %q, %v, want map[a.json:A] and nil", got, err)
		}
	})
}

func TestReadNamesAnEntryOfADirWithATrailingSeparator(t *testing.T) {
	dir := t.TempDir() + "/"
	writeFile(t, filepath.Join(dir, "notes.txt"), "x")

	_, err := Read(dir, jsonNames)
	want := renameText(dir+"notes.txt", "notes.txt", dir)
	if !errors.Is(err, ErrUnexpectedEntry) || err.Error() != want {
		t.Errorf("Read() error = %v, want ErrUnexpectedEntry with the text %q", err, want)
	}
}

func TestReadRefusesTheFirstEntryByName(t *testing.T) {
	t.Run("plain directory", func(t *testing.T) {
		// The names are many, so that an order other than by name is unlikely to start
		// with b.txt.
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "a.json"), "A")
		for c := 'z'; c >= 'b'; c-- {
			writeFile(t, filepath.Join(dir, string(c)+".txt"), "x")
		}

		_, err := Read(dir, jsonNames)
		want := renameText(filepath.Join(dir, "b.txt"), "b.txt", dir)
		if !errors.Is(err, ErrUnexpectedEntry) || err.Error() != want {
			t.Errorf("Read() error = %v, want ErrUnexpectedEntry with the text %q", err, want)
		}
	})
	t.Run("earlier name in the version", func(t *testing.T) {
		dir := volumeWithKey(t)
		writeFile(t, filepath.Join(dir, "..data", "b.txt"), "x")
		writeFile(t, filepath.Join(dir, "c.txt"), "x")

		_, err := Read(dir, jsonNames)
		want := renameText(filepath.Join(dir, "b.txt"), "b.txt", dir)
		if !errors.Is(err, ErrUnexpectedEntry) || err.Error() != want {
			t.Errorf("Read() error = %v, want ErrUnexpectedEntry with the text %q", err, want)
		}
	})
	t.Run("earlier name beside ..data", func(t *testing.T) {
		dir := volumeWithKey(t)
		writeFile(t, filepath.Join(dir, "b.txt"), "x")
		writeFile(t, filepath.Join(dir, "..data", "c.txt"), "x")

		_, err := Read(dir, jsonNames)
		want := renameText(filepath.Join(dir, "b.txt"), "b.txt", dir)
		if !errors.Is(err, ErrUnexpectedEntry) || err.Error() != want {
			t.Errorf("Read() error = %v, want ErrUnexpectedEntry with the text %q", err, want)
		}
	})
}

// entryAt is an entry of TestReadJudgesEveryKindOfEntry as its error texts name it.
type entryAt struct {
	// path names the entry under dir as Read is given dir.
	path, name, dir string
	// target is what the entry links to, or "" where it is no link.
	target string
	// resolved is the path of the entry with the links of dir resolved, which the os
	// package names.
	resolved string
}

func (e entryAt) reads() string    { return "" }
func (e entryAt) rename() string   { return renameText(e.path, e.name, e.dir) }
func (e entryAt) remove() string   { return removeText(e.path, e.name, e.dir) }
func (e entryAt) replace() string  { return replaceText(e.path, e.name, e.dir) }
func (e entryAt) dangling() string { return danglingText(e.path, e.name, e.dir, e.target) }
func (e entryAt) loops() string {
	return e.path + ": stat " + e.resolved + ": too many levels of symbolic links"
}

// aRegularFile, aDirectory, and each aLink function create at path the entry their name
// describes, and return the target of the link they create, or "".
func aRegularFile(t *testing.T, path string) string {
	writeFile(t, path, "E")
	return ""
}

func aLinkToARegularFileOutsideDir(t *testing.T, path string) string {
	target := filepath.Join(t.TempDir(), "elsewhere")
	writeFile(t, target, "E")
	symlink(t, target, path)
	return target
}

func aDirectory(t *testing.T, path string) string {
	mkdir(t, path)
	return ""
}

func aLinkToADirectory(t *testing.T, path string) string {
	target := t.TempDir()
	symlink(t, target, path)
	return target
}

func aLinkThatLeadsNowhere(t *testing.T, path string) string {
	target := filepath.Join(t.TempDir(), "absent")
	symlink(t, target, path)
	return target
}

func aLinkToItself(t *testing.T, path string) string {
	target := filepath.Base(path)
	symlink(t, target, path)
	return target
}

// Read judges an entry by its name and by what it resolves to, both at once, so the error
// for an entry it refuses offers the remedy that fits that entry. Every such error names
// the entry under dir as Read is given dir.
func TestReadJudgesEveryKindOfEntry(t *testing.T) {
	for _, layout := range []struct {
		name string
		// build returns dir, the path Read is given, and the directory the entry goes in.
		build func(t *testing.T) (dir, entries string)
	}{
		{"plain directory", func(t *testing.T) (string, string) {
			dir := t.TempDir()
			return dir, dir
		}},
		{"dir is alias/..", func(t *testing.T) (string, string) {
			physical := t.TempDir()
			dir, _ := throughDotDot(t, physical)
			return dir, physical
		}},
		{"beside ..data", func(t *testing.T) (string, string) {
			dir := volumeWithKey(t)
			return dir, dir
		}},
		{"in the version ..data links to", func(t *testing.T) (string, string) {
			dir := volumeWithKey(t)
			return dir, filepath.Join(dir, "..data")
		}},
	} {
		for _, entry := range []struct {
			kind, name string
			// make creates the entry at path and returns its link target, or "".
			make func(t *testing.T, path string) string
			// content is what Read returns for the entry; an entry Read refuses has none.
			content string
			want    func(entryAt) string
			wantErr error
		}{
			{"a regular file", "e.json", aRegularFile, "E", entryAt.reads, nil},
			{"a regular file", "e.txt", aRegularFile, "", entryAt.rename, ErrUnexpectedEntry},
			{"a link to a regular file outside dir", "e.json", aLinkToARegularFileOutsideDir, "E", entryAt.reads, nil},
			{"a link to a regular file outside dir", "e.txt", aLinkToARegularFileOutsideDir, "", entryAt.rename,
				ErrUnexpectedEntry},
			{"a directory", "e.json", aDirectory, "", entryAt.replace, ErrUnexpectedEntry},
			{"a directory", "e.txt", aDirectory, "", entryAt.remove, ErrUnexpectedEntry},
			{"a link to a directory", "e.json", aLinkToADirectory, "", entryAt.replace, ErrUnexpectedEntry},
			{"a link to a directory", "e.txt", aLinkToADirectory, "", entryAt.remove, ErrUnexpectedEntry},
			{"a link that leads nowhere", "e.json", aLinkThatLeadsNowhere, "", entryAt.dangling, fs.ErrNotExist},
			{"a link that leads nowhere", "e.txt", aLinkThatLeadsNowhere, "", entryAt.remove, ErrUnexpectedEntry},
			{"a link to itself", "e.json", aLinkToItself, "", entryAt.loops, syscall.ELOOP},
			{"a link to itself", "e.txt", aLinkToItself, "", entryAt.remove, ErrUnexpectedEntry},
		} {
			t.Run(layout.name+", "+entry.kind+" "+entry.name, func(t *testing.T) {
				dir, entries := layout.build(t)
				target := entry.make(t, filepath.Join(entries, entry.name))
				resolved, err := filepath.EvalSymlinks(entries)
				if err != nil {
					t.Fatal(err)
				}
				want := entry.want(entryAt{dir + "/" + entry.name, entry.name, dir, target,
					filepath.Join(resolved, entry.name)})

				got, err := Read(dir, jsonNames)
				var text string
				if err != nil {
					text = err.Error()
				}
				if text != want || (entry.wantErr != nil && !errors.Is(err, entry.wantErr)) ||
					string(got[entry.name]) != entry.content {
					t.Errorf("Read(%s) = %q, %v; want %s with %q and the error text %q, wrapping %v",
						dir, got, err, entry.name, entry.content, want, entry.wantErr)
				}
			})
		}
	}
}

// lost+found is refused even by a caller that would accept every name, because the
// entry means that the directory is the root of a file system, not that a file is
// misnamed.
//
// The path may be fixed, and the installation may run without Kubernetes, so the first
// remedy needs neither a setting nor a volume.
func TestReadRefusesTheRootOfAFileSystem(t *testing.T) {
	acceptAll := Names{Match: func(string) bool { return true }, Description: "is any name"}
	for _, layout := range []struct {
		name string
		// build returns dir, the path Read is given, for a directory that holds lost+found.
		build func(t *testing.T) string
	}{
		{"plain directory", func(t *testing.T) string {
			dir := t.TempDir()
			mkdir(t, filepath.Join(dir, "lost+found"))
			return dir
		}},
		{"dir is alias/..", func(t *testing.T) string {
			physical := t.TempDir()
			mkdir(t, filepath.Join(physical, "lost+found"))
			dir, _ := throughDotDot(t, physical)
			return dir
		}},
	} {
		t.Run(layout.name, func(t *testing.T) {
			dir := layout.build(t)

			_, err := Read(dir, acceptAll)
			want := "directory is the root of a file system: " + dir + " holds lost+found; mount a subdirectory " +
				"of that file system at " + dir + " instead, or, on Kubernetes, mount a ConfigMap, a Secret, or a " +
				"projected volume there, or set subPath in the volume mount to a subdirectory of the volume"
			if !errors.Is(err, ErrFileSystemRoot) || err.Error() != want {
				t.Errorf("Read() error = %v, want ErrFileSystemRoot with the text %q", err, want)
			}
		})
	}
}

func TestReadRefusesTheRootOfAFileSystemWhateverElseItHolds(t *testing.T) {
	t.Run("a name the caller does not recognize", func(t *testing.T) {
		// config sorts before lost+found, so an entry-by-entry check would refuse config
		// first and send the operator to delete the wrong thing.
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "config"), "x")
		mkdir(t, filepath.Join(dir, "lost+found"))

		_, err := Read(dir, jsonNames)
		if !errors.Is(err, ErrFileSystemRoot) {
			t.Errorf("Read() error = %v, want ErrFileSystemRoot", err)
		}
	})
	t.Run("a ..data link that leads nowhere", func(t *testing.T) {
		dir := t.TempDir()
		symlink(t, "..2026_11_30_12_00_00.000000001", filepath.Join(dir, "..data"))
		mkdir(t, filepath.Join(dir, "lost+found"))

		got, err := Read(dir, jsonNames)
		if !errors.Is(err, ErrFileSystemRoot) {
			t.Errorf("Read() = %q, %v, want ErrFileSystemRoot", got, err)
		}
	})
	t.Run("a ..data link it cannot resolve", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root resolves a link whatever the mode of its directory")
		}
		dir := t.TempDir()
		ts := kubeletVolume(t, dir)
		writeFile(t, filepath.Join(ts, "a.json"), "A")
		mkdir(t, filepath.Join(dir, "lost+found"))
		if err := os.Chmod(dir, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		got, err := Read(dir, jsonNames)
		if !errors.Is(err, ErrFileSystemRoot) {
			t.Errorf("Read() = %q, %v, want ErrFileSystemRoot", got, err)
		}
	})
	t.Run("a ..data link", func(t *testing.T) {
		dir := t.TempDir()
		ts := kubeletVolume(t, dir)
		writeFile(t, filepath.Join(ts, "a.json"), "A")
		mkdir(t, filepath.Join(dir, "lost+found"))

		got, err := Read(dir, jsonNames)
		if !errors.Is(err, ErrFileSystemRoot) {
			t.Errorf("Read() = %q, %v, want ErrFileSystemRoot", got, err)
		}
	})
}

// Without ..data, the link the kubelet writes for a key leads nowhere.
func TestReadReportsAKeyWhoseLinkLeadsNowhere(t *testing.T) {
	target := t.TempDir()
	symlink(t, "..data/a.json", filepath.Join(target, "a.json"))
	dir := filepath.Join(t.TempDir(), "alias")
	symlink(t, target, dir)

	got, err := Read(dir, jsonNames)
	want := danglingText(dir+"/a.json", "a.json", dir, "..data/a.json")
	if !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
		t.Errorf("Read() = %q, %v, want fs.ErrNotExist with the text %q", got, err, want)
	}
}

func TestReadReportsAFileItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file whatever its mode")
	}
	dir := t.TempDir()
	path := filepath.Join(kubeletVolume(t, dir), "a.json")
	writeFile(t, path, "A")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}

	got, err := Read(dir, jsonNames)
	want := dir + "/a.json: "
	if !errors.Is(err, fs.ErrPermission) || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("Read() = %q, %v, want fs.ErrPermission starting with %q", got, err, want)
	}
}

// An error from the os package names dir, or the entry under dir, as Read is given dir,
// also where dir is alias/.., which filepath.Join cleans to the directory that holds alias.
func TestReadNamesWhatItCannotReadUnderDirAsGiven(t *testing.T) {
	for _, tc := range []struct {
		name string
		// make creates, in physical, what Read cannot read, and returns the part of the
		// error's prefix after dir.
		make    func(t *testing.T, physical string) (named string)
		wantErr error
	}{
		{"a ..data link that leads nowhere", func(t *testing.T, physical string) string {
			symlink(t, "..2026_11_30_12_00_00.000000001", filepath.Join(physical, "..data"))
			return "/..data"
		}, fs.ErrNotExist},
		{"a version it cannot list", func(t *testing.T, physical string) string {
			if os.Geteuid() == 0 {
				t.Skip("root lists a directory whatever its mode")
			}
			ts := kubeletVolume(t, physical)
			if err := os.Chmod(ts, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(ts, 0o700) })
			return ""
		}, fs.ErrPermission},
		{"a file it cannot read", func(t *testing.T, physical string) string {
			if os.Geteuid() == 0 {
				t.Skip("root reads a file whatever its mode")
			}
			writeFile(t, filepath.Join(physical, "e.json"), "E")
			if err := os.Chmod(filepath.Join(physical, "e.json"), 0); err != nil {
				t.Fatal(err)
			}
			return "/e.json"
		}, fs.ErrPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			physical := t.TempDir()
			named := tc.make(t, physical)
			dir, _ := throughDotDot(t, physical)

			got, err := Read(dir, jsonNames)
			want := dir + named + ": "
			if !errors.Is(err, tc.wantErr) || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("Read(%s) = %q, %v, want %v starting with %q", dir, got, err, tc.wantErr, want)
			}
		})
	}
}

func TestReadReportsADirectoryItCannotOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a directory whatever its mode")
	}
	for _, tc := range []struct {
		name string
		mode func(parent, dir string) (path string, perm os.FileMode)
	}{
		{"dir without read permission", func(_, dir string) (string, os.FileMode) { return dir, 0o300 }},
		{"parent without search permission", func(parent, _ string) (string, os.FileMode) { return parent, 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "config")
			mkdir(t, dir)
			writeFile(t, filepath.Join(dir, "a.json"), "A")
			path, perm := tc.mode(parent, dir)
			if err := os.Chmod(path, perm); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(path, 0o700) })

			got, err := Read(dir, jsonNames)
			if !errors.Is(err, fs.ErrPermission) {
				t.Errorf("Read() = %q, %v, want fs.ErrPermission", got, err)
			}
		})
	}
}

// An unset setting arrives as "", which filepath.EvalSymlinks resolves to the working
// directory.
func TestReadReportsAnEmptyPath(t *testing.T) {
	got, err := Read("", Names{Match: func(string) bool { return true }, Description: "is any name"})
	want := "the configuration directory path is empty"
	if !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
		t.Errorf("Read(\"\") = %q, %v, want fs.ErrNotExist with the text %q", got, err, want)
	}
}

func TestReadReportsADirectoryThatIsARegularFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	writeFile(t, dir, "x")

	got, err := Read(dir, jsonNames)
	if !errors.Is(err, syscall.ENOTDIR) || !strings.Contains(err.Error(), dir) ||
		strings.Contains(err.Error(), "..data") {
		t.Errorf("Read() = %q, %v, want syscall.ENOTDIR naming %s and no ..data", got, err, dir)
	}
}

// dir is a link, so the os package names the directory the link leads to, and only Read
// can name dir as configured.
func TestReadNamesALinkedDirAsConfigured(t *testing.T) {
	t.Run("link to a missing directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "alias")
		symlink(t, filepath.Join(t.TempDir(), "absent"), dir)

		got, err := Read(dir, jsonNames)
		want := dir + ": "
		if !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("Read() = %q, %v, want fs.ErrNotExist starting with %q", got, err, want)
		}
	})
	t.Run("link to a directory it cannot list", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root lists a directory whatever its mode")
		}
		target := t.TempDir()
		dir := filepath.Join(t.TempDir(), "alias")
		symlink(t, target, dir)
		if err := os.Chmod(target, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(target, 0o700) })

		got, err := Read(dir, jsonNames)
		want := dir + ": "
		if !errors.Is(err, fs.ErrPermission) || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("Read() = %q, %v, want fs.ErrPermission starting with %q", got, err, want)
		}
	})
}

// The error from the os package already names dir, so the text names it once.
func TestReadReportsAMissingDirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "absent")

	_, err = Read(dir, jsonNames)
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != dir || !errors.Is(err, fs.ErrNotExist) ||
		strings.Count(err.Error(), dir) != 1 {
		t.Errorf("Read() error = %v, want an fs.PathError for %s with fs.ErrNotExist, naming it once", err, dir)
	}
}

func TestReadReturnsTheKeysOfASubdirectoryOfAVolume(t *testing.T) {
	dir, _ := volumeSubdirectory(t)

	got, err := Read(dir, jsonNames)
	if err != nil {
		t.Fatalf("Read() error = %v, want nil", err)
	}
	if len(got) != 1 || string(got["a.json"]) != "A1" {
		t.Errorf("Read() = %q, want map[a.json:A1]", got)
	}
}
