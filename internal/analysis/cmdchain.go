// cmdchain.go: reads one Linux command line the way a shell would, to see a
// file that is fetched and then run (#43). stager.go's rule is its only
// caller; the rule and its cited basis are there.
//
// It is a reader, not an interpreter: nothing is expanded or resolved (no
// variables, no globs against a disk, no PATH), names are compared as text.
// What it must get right is the shape of a one-line stager:
//   - The line is an argv joined by spaces, so `sh -c SCRIPT` arrives as plain
//     text with the script's own quotes intact. Quotes therefore group and are
//     dropped; a quote that never closes (an apostrophe in an argument, whose
//     quoting the join lost) makes the lexer read quotes as plain separators.
//   - A script can carry another: sh -c, ssh host 'cmd'. The lab's
//     Gafgyt ran its download through ssh. Carried scripts are read in place.
//
// GUARD: the input is guest data (the agent sends up to 32 KiB of argv per
// event), so every loop is bounded: the line is cut at chainScanMax, lexing is
// linear, at most chainCmdMax commands are read across carried scripts of at
// most chainDepthMax levels, and a glob word is matched only when it and the
// file name are at most globMax bytes, for at most chainGlobMax words
// (path.Match is quadratic: one 16 KiB line of 120-byte globs against sixteen
// 255-byte names cost about 90 ms before these limits, under 1 ms after).
// Do not add a resolver here: its cost would be the guest's to choose.
package analysis

import (
	"path"
	"strings"
)

const (
	chainScanMax  = 16 << 10 // bytes of a command line read
	chainCmdMax   = 256      // simple commands read, carried scripts included
	chainFilesMax = 16       // downloaded file names tracked
	chainDepthMax = 3        // scripts carried by scripts
	chainGlobMax  = 16       // glob words matched against the downloads
	globMax       = 32       // bytes of a glob word or file name path.Match reads
)

// chainFetchers are the downloaders a loader finds on the guest; ftpget is
// busybox's. scp, sftp, rsync and finger (also in T1105's list) are not read:
// no stager cited in stager.go uses them.
var chainFetchers = map[string]bool{"wget": true, "curl": true, "tftp": true, "ftpget": true}

// chainShells run a script file named on their command line (`sh /tmp/.s`).
var chainShells = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true}

// downloadAndRun returns the evidence when one command line fetches a file and
// later runs that same file (run), and the chmod that made it executable
// (chmod, "" when none did). cmdline keeps the guest's case: wget's -O and -o
// mean different things.
func downloadAndRun(cmdline string) (run, chmod string) {
	if len(cmdline) > chainScanMax {
		cmdline = cmdline[:chainScanMax]
	}
	if !strings.Contains(cmdline, "wget") && !strings.Contains(cmdline, "curl") &&
		!strings.Contains(cmdline, "tftp") && !strings.Contains(cmdline, "ftpget") {
		return "", ""
	}
	type download struct{ file, text string }
	var got []download
	globs := chainGlobMax
	linked := func(target string) *download {
		if strings.ContainsAny(target, "*?[") {
			if globs--; globs < 0 {
				return nil
			}
		}
		for i := range got {
			if sameFile(target, got[i].file) {
				return &got[i]
			}
		}
		return nil
	}
	budget := chainCmdMax
	for _, w := range commandsOf(cmdline, 0, &budget) {
		text := trunc(strings.Join(w, " "), 80)
		switch name := path.Base(w[0]); {
		case name == "chmod":
			mode, files := chmodArgs(w)
			if len(files) > chainFilesMax {
				files = files[:chainFilesMax]
			}
			for _, f := range files {
				if chmod == "" && addsExecBit(mode) && linked(f) != nil {
					chmod = text
				}
			}
		case chainFetchers[name]:
			if f := fetchedFile(name, w); f != "" && len(got) < chainFilesMax {
				got = append(got, download{f, text})
			}
		case run == "":
			if d := linked(runTarget(w)); d != nil {
				run = trunc(d.text+" ... "+text, 140)
			}
		}
	}
	if run == "" {
		return "", ""
	}
	return run, chmod
}

// === reading the line ===

// commandsOf returns the simple commands of a script in run order, each
// stripped of its wrappers, with the scripts they carry read in place of the
// carrying command. budget is the commands still allowed.
func commandsOf(script string, depth int, budget *int) [][]string {
	var out [][]string
	for _, w := range lexScript(script) {
		if w = stripWrappers(w); len(w) == 0 {
			continue
		}
		if inner, ok := carried(w); ok && depth < chainDepthMax {
			out = append(out, commandsOf(inner, depth+1, budget)...)
			continue
		}
		if *budget--; *budget < 0 {
			break
		}
		out = append(out, w)
	}
	return out
}

// lexScript splits a script into simple commands of words. A quote that never
// closes means the quoting was lost with the argv join, so the quotes are
// read as plain word separators instead: the commands around them survive.
func lexScript(s string) [][]string {
	if cmds, ok := lex(s, true); ok {
		return cmds
	}
	cmds, _ := lex(s, false)
	return cmds
}

// lex reads one script. Commands end at ; newline | && & ( ) and a backtick;
// & belongs to its word in `a=1&b=2`, `2>&1` and `&>f`. group makes quotes
// group words; balanced is false when one never closed.
func lex(s string, group bool) (cmds [][]string, balanced bool) {
	var words []string
	var cur []byte
	started := false // a word is being built: an empty "" is a word too
	add := func(x string) { cur, started = append(cur, x...), true }
	flush := func() {
		if started {
			words = append(words, string(cur))
			cur, started = cur[:0], false
		}
	}
	end := func() {
		flush()
		if len(words) > 0 {
			cmds = append(cmds, words)
			words = nil
		}
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			if i++; s[i] != '\n' { // backslash-newline continues the line
				add(s[i : i+1])
			}
		case group && c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, false
			}
			add(s[i+1 : i+1+j])
			i += j + 1
		case group && c == '"':
			closed := false
			for i++; i < len(s) && !closed; i++ {
				switch {
				case s[i] == '"':
					closed = true
				case s[i] == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`\n", s[i+1]) >= 0:
					if i++; s[i] != '\n' {
						add(s[i : i+1])
					}
				default:
					add(s[i : i+1])
				}
			}
			if !closed {
				return nil, false
			}
			i-- // the loop's own increment steps past the closing quote
			started = true
		case !group && (c == '\'' || c == '"'):
			flush()
		case c == ';' || c == '\n' || c == '|' || c == '`' || c == '(' || c == ')':
			end()
		case c == '&':
			switch {
			case i+1 < len(s) && s[i+1] == '&':
				end()
				i++
			case (i+1 == len(s) || strings.IndexByte(" \t\n;", s[i+1]) >= 0) && (i == 0 || s[i-1] != '>' && s[i-1] != '<'):
				end()
			default:
				add("&")
			}
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case c == '#' && !started: // a comment runs to the end of the line
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		default:
			add(s[i : i+1])
		}
	}
	end()
	return cmds, true
}

// stripWrappers drops what only changes how or where the next command runs:
// variable assignments, the shell keywords a one-line stager's commands follow
// (`do` of a loop, `then`, `if`, a retry loop's `until`), sudo, nohup and
// busybox itself (`busybox wget` is the wget applet).
func stripWrappers(w []string) []string {
	for len(w) > 0 {
		switch name := path.Base(w[0]); {
		case isAssignment(w[0]) || wrapperWords[name]:
			w = w[1:]
		case name == "sudo":
			w = skipOptions(w[1:], "-u", "-g")
		default:
			return w
		}
	}
	return w
}

var wrapperWords = map[string]bool{"do": true, "then": true, "if": true, "until": true, "nohup": true, "busybox": true}

// skipOptions drops leading -options; the ones named take a value word too.
func skipOptions(w []string, withValue ...string) []string {
	for len(w) > 0 && strings.HasPrefix(w[0], "-") {
		takes := false
		for _, o := range withValue {
			takes = takes || w[0] == o
		}
		if w = w[1:]; takes && len(w) > 0 {
			w = w[1:]
		}
	}
	return w
}

func isAssignment(s string) bool {
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return false
	}
	for j := 0; j < i; j++ {
		c := s[j]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || j > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// sshArgOpts are ssh's options that take a value word (ssh(1)).
var sshArgOpts = []string{"-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"}

// carried returns the script a command hands to another shell: `sh -c SCRIPT`
// (bash, dash, ash, zsh and ksh too) and `ssh [options] host SCRIPT`, which
// runs it on the other host. The words are joined back with spaces: that is
// the text the other shell is given.
func carried(w []string) (string, bool) {
	var rest []string
	switch path.Base(w[0]) {
	case "sh", "bash", "dash", "ash", "zsh", "ksh":
		for k := 1; k < len(w) && strings.HasPrefix(w[k], "-"); k++ {
			if !strings.HasPrefix(w[k], "--") && strings.Contains(w[k], "c") {
				rest = w[k+1:]
				break
			}
		}
	case "ssh":
		if w = skipOptions(w[1:], sshArgOpts...); len(w) > 0 { // the host
			rest = w[1:]
		}
	}
	if len(rest) == 0 {
		return "", false
	}
	return strings.Join(rest, " "), true
}

// === what a command fetches, makes executable and runs ===

// fetchedFile is the base name of the file a fetch command writes, "" when it
// writes none (to stdout, or an upload). A redirect of its stdout wins:
// Mirai's loader sends `wget URL -O - > dvrHelper`.
func fetchedFile(tool string, w []string) string {
	var name string
	switch tool {
	case "wget":
		name = wgetFile(w)
	case "curl":
		name = curlFile(w)
	case "tftp":
		name = tftpFile(w)
	case "ftpget":
		name = ftpgetFile(w)
	}
	if r := redirectedTo(w); r != "" {
		name = r
	}
	return name
}

// redirectedTo is the file a command's stdout is redirected into ("" for
// none, /dev/null, or a descriptor such as >&2). `2>` and `&>` are other
// streams and are not read.
func redirectedTo(w []string) string {
	for i, a := range w {
		var target string
		switch {
		case (a == ">" || a == ">>") && i+1 < len(w):
			target = w[i+1]
		case strings.HasPrefix(a, ">") && !strings.HasPrefix(a, ">&"):
			target = strings.TrimLeft(a, ">")
		}
		if target != "" && target != "/dev/null" {
			return path.Base(target)
		}
	}
	return ""
}

func wgetFile(w []string) string {
	var out, link string
	for i := 1; i < len(w); i++ {
		a := w[i]
		switch {
		case a == "--output-document":
			if i+1 < len(w) {
				out = w[i+1]
				i++
			}
		case strings.HasPrefix(a, "--output-document="):
			out = strings.TrimPrefix(a, "--output-document=")
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-"):
			// A cluster (-O f, -qO f, -qOf, -qO-): the file follows the O.
			// Lower-case -o is wget's log file, not an output.
			if j := strings.IndexByte(a, 'O'); j > 0 {
				if rest := a[j+1:]; rest != "" {
					out = rest
				} else if i+1 < len(w) {
					out = w[i+1]
					i++
				}
			}
		case link == "" && looksLikeURL(a):
			link = a
		}
	}
	switch out {
	case "-":
		return ""
	case "":
		return urlBase(link) // wget names the file after the URL
	}
	return path.Base(out)
}

// curlArgOpts are curl's short options that take a value, as `curl --help all`
// of curl 8.23 lists them, except -o (read apart) and -h (its value is
// optional). A cluster ends at one: `-fsSLH X` must not read the X as a URL.
const curlArgOpts = "EKCbcdDFPHmxUQreXYytzTuAw"

func curlFile(w []string) string {
	var out, link string
	remote := false
	for i := 1; i < len(w); i++ {
		a := w[i]
		switch {
		case a == "--output":
			if i+1 < len(w) {
				out = w[i+1]
				i++
			}
		case a == "--remote-name" || a == "--remote-name-all":
			remote = true
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-") && len(a) > 1:
			// A cluster (-sO, -fsSLo f): O names the file after the URL, o
			// takes the output file, and a letter that takes a value ends
			// the cluster (its value is neither a file nor a URL we want).
			for k := 1; k < len(a); k++ {
				if c := a[k]; c == 'O' {
					remote = true
				} else if c == 'o' {
					if rest := a[k+1:]; rest != "" {
						out = rest
					} else if i+1 < len(w) {
						out = w[i+1]
						i++
					}
					break
				} else if strings.IndexByte(curlArgOpts, c) >= 0 {
					if a[k+1:] == "" {
						i++
					}
					break
				}
			}
		case link == "" && looksLikeURL(a):
			link = a
		}
	}
	switch {
	case out == "-":
		return ""
	case out != "":
		return path.Base(out)
	case remote:
		return urlBase(link)
	}
	return ""
}

// tftpFile: busybox `tftp -g -l local -r remote host` (what Mirai's loader
// sends) and tftp-hpa `tftp host -c get remote [local]`. -p and put upload.
func tftpFile(w []string) string {
	var local, remote string
	next := func(i int) string {
		if i+1 < len(w) {
			return w[i+1]
		}
		return ""
	}
	for i := 1; i < len(w); i++ {
		switch w[i] {
		case "-p", "put":
			return ""
		case "-l":
			local = next(i)
		case "-r":
			remote = next(i)
		case "get":
			remote = next(i)
			if l := next(i + 1); l != "" && !strings.HasPrefix(l, "-") {
				local = l
			}
		}
	}
	switch {
	case local == "-":
		return ""
	case local != "":
		return path.Base(local)
	case remote != "":
		return path.Base(remote)
	}
	return ""
}

// ftpgetFile: busybox `ftpget [options] HOST [LOCAL_FILE] REMOTE_FILE`. With
// two words after the options the local file is named after the remote one,
// with three it is the second: either way, the second word.
func ftpgetFile(w []string) string {
	var pos []string
	for i := 1; i < len(w); i++ {
		switch a := w[i]; {
		case a == "-u" || a == "-p" || a == "-P":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) < 2 {
		return ""
	}
	return path.Base(pos[1])
}

// looksLikeURL: a scheme, or a host.name/path word (wget takes `1.2.3.4/x`).
func looksLikeURL(s string) bool {
	if strings.Contains(s, "://") {
		return true
	}
	host, _, ok := strings.Cut(s, "/")
	return ok && strings.Contains(host, ".") &&
		strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:@") == ""
}

// urlBase is the file name `curl -O` and a bare `wget URL` save: the last path
// segment, index.html for a URL that ends in a slash. The query is cut: a
// stager that runs the file by name names it with -O anyway.
func urlBase(link string) string {
	if link == "" {
		return ""
	}
	if _, rest, ok := strings.Cut(link, "://"); ok {
		link = rest
	}
	_, p, _ := strings.Cut(link, "/")
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" || strings.HasSuffix(p, "/") {
		return "index.html"
	}
	return path.Base(p)
}

var chmodFlags = map[string]bool{"-R": true, "-f": true, "-v": true, "-c": true, "-h": true, "-H": true, "-L": true, "-P": true}

// chmodArgs splits `chmod [options] MODE FILE...`. A leading `-x` is a mode
// (it removes the bit), so only the real options are skipped.
func chmodArgs(w []string) (mode string, files []string) {
	i := 1
	for i < len(w) && (chmodFlags[w[i]] || strings.HasPrefix(w[i], "--")) {
		i++
	}
	if i >= len(w) {
		return "", nil
	}
	return w[i], w[i+1:]
}

// addsExecBit: 755, 0777, 4755, +x, a+x, u=rwx, ug+rx. 644, 600, -x and +X
// (only where already executable) do not.
func addsExecBit(mode string) bool {
	if len(mode) >= 3 && len(mode) <= 4 && strings.Trim(mode, "01234567") == "" {
		for _, d := range mode[len(mode)-3:] {
			if (d-'0')&1 == 1 {
				return true
			}
		}
		return false
	}
	for _, clause := range strings.Split(mode, ",") {
		if i := strings.IndexAny(clause, "+-="); i >= 0 && clause[i] != '-' && strings.Contains(clause[i+1:], "x") {
			return true
		}
	}
	return false
}

// runTarget is the file a simple command runs: its own path (./x, /tmp/x), or
// the script a shell is given (sh x). "" for anything else, so a fetched .deb
// handed to dpkg is not "run".
func runTarget(w []string) string {
	c := w[0]
	if chainShells[path.Base(c)] {
		for _, a := range w[1:] {
			if !strings.HasPrefix(a, "-") {
				return a
			}
		}
		return ""
	}
	if strings.HasPrefix(c, "./") || strings.HasPrefix(c, "../") || strings.HasPrefix(c, "/") || strings.HasPrefix(c, "~/") {
		return c
	}
	return ""
}

// sameFile: target (a word of a later command, maybe a glob such as `*`)
// names the downloaded file, by base name: the directory is the shell's
// current one and may differ in spelling (`./x`, `/tmp/x`), the name does not.
func sameFile(target, file string) bool {
	if target == "" {
		return false
	}
	b := path.Base(target)
	if b == file {
		return true
	}
	if len(b) > globMax || len(file) > globMax || !strings.ContainsAny(b, "*?[") {
		return false
	}
	if strings.HasPrefix(file, ".") && !strings.HasPrefix(b, ".") { // a shell's * skips dotfiles
		return false
	}
	ok, err := path.Match(b, file)
	return err == nil && ok
}
