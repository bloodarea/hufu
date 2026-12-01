// Hufu guard enforces AGENTS.md and technical contract sections 4.3/5.3.
// Keep this tool standard-library-only; never print source lines or secret values.
// Fixtures belong under testdata and must not become production Go packages.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: guard {all|proxy|logs|docs|headers|quality} ROOT")
		os.Exit(2)
	}
	root, err := filepath.Abs(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: cannot resolve root:", err)
		os.Exit(2)
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		fmt.Fprintln(os.Stderr, "ERROR: ROOT must be an existing directory")
		os.Exit(2)
	}
	fmt.Println("SCOPE Go: excludes references/, docs/internal/, vendor/, testdata/, node_modules/ and hidden directories")
	checks := map[string]func(string) bool{"proxy": checkProxy, "logs": checkLogs, "docs": checkDocs, "headers": checkHeaders, "quality": checkQuality}
	modes := []string{os.Args[1]}
	if os.Args[1] == "all" {
		modes = []string{"proxy", "logs", "docs", "headers", "quality"}
	} else if _, ok := checks[os.Args[1]]; !ok {
		fmt.Fprintln(os.Stderr, "ERROR: unknown check:", os.Args[1])
		os.Exit(2)
	}
	ok := true
	for _, mode := range modes {
		if !checks[mode](root) {
			ok = false
		}
	}
	if !ok {
		fmt.Println("FAIL guard: one or more checks failed")
		os.Exit(1)
	}
	fmt.Println("PASS guard: all requested checks passed (see SKIP reasons above)")
}

func relative(root, path string) string {
	p, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(p)
}

// Do not scan vendored/reference projects or intentionally isolated fixtures.
func excludedDir(name string) bool {
	return strings.HasPrefix(name, ".") || name == "testdata" || name == "references" || name == "vendor" || name == "node_modules"
}

func goFiles(root string) ([]string, error) {
	var paths []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != root && d.IsDir() && (excludedDir(d.Name()) || relative(root, path) == "docs/internal") {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".go") {
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("Go source symlink is not scanned: %s", path)
			}
			paths = append(paths, path)
		}
		return nil
	})
	sort.Strings(paths)
	return paths, err
}

func absent(root, dir, check string) (bool, bool) {
	info, err := os.Stat(filepath.Join(root, dir))
	if errors.Is(err, os.ErrNotExist) {
		fmt.Printf("SKIP %s: %s does not exist\n", check, dir)
		return true, true
	}
	if err != nil || !info.IsDir() {
		fmt.Printf("ERROR %s: cannot read directory %s\n", check, dir)
		return true, false
	}
	return false, true
}

func imports(file *ast.File) map[string]string {
	out := make(map[string]string)
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := filepath.Base(path)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		out[name] = path
	}
	return out
}

func scanGo(root, rule string, paths []string, inspect func(*token.FileSet, *ast.File, map[string]string) bool) bool {
	ok := true
	for _, path := range paths {
		positions := token.NewFileSet()
		file, err := parser.ParseFile(positions, path, nil, parser.AllErrors|parser.ParseComments)
		if err != nil {
			// Parser errors contain locations, not file contents.
			fmt.Printf("ERROR %s: %s: %v\n", rule, relative(root, path), err)
			ok = false
			continue
		}
		if !inspect(positions, file, imports(file)) {
			ok = false
		}
	}
	if ok {
		fmt.Printf("PASS %s: scanned %d Go files\n", rule, len(paths))
	}
	return ok
}

func checkProxy(root string) bool {
	if done, ok := absent(root, "internal/proxy", "proxy"); done {
		return ok
	}
	paths, err := goFiles(filepath.Join(root, "internal/proxy"))
	if err != nil {
		fmt.Println("ERROR proxy:", err)
		return false
	}
	if len(paths) == 0 {
		fmt.Println("SKIP proxy: internal/proxy contains no Go source or tests")
		return true
	}
	return scanGo(root, "proxy", paths, func(positions *token.FileSet, file *ast.File, imps map[string]string) bool {
		ok := true
		ast.Inspect(file, func(node ast.Node) bool {
			var path, name string
			switch n := node.(type) {
			case *ast.SelectorExpr:
				if id, yes := n.X.(*ast.Ident); yes {
					path, name = imps[id.Name], n.Sel.Name
				}
			case *ast.Ident:
				path, name = imps["."], n.Name
			}
			readAll := (path == "io" || path == "io/ioutil") && name == "ReadAll"
			buffer := path == "bytes" && (name == "Buffer" || name == "NewBuffer" || name == "NewBufferString")
			if readAll || buffer {
				pos := positions.Position(node.Pos())
				fmt.Printf("%s:%d: PROXY_BUFFER: forbidden %s.%s; use bounded streaming\n", relative(root, pos.Filename), pos.Line, path, name)
				ok = false
			}
			return true
		})
		return ok
	})
}

// Split camelCase, acronym boundaries and snake_case, so PAT matches but path
// and dispatch do not. This is a conservative lexical rule, not taint analysis.
func words(name string) []string {
	runes := []rune(name)
	var out strings.Builder
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			out.WriteByte(' ')
			continue
		}
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(runes[i-1]) || (unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1]))) {
			out.WriteByte(' ')
		}
		out.WriteRune(unicode.ToLower(r))
	}
	return strings.Fields(out.String())
}

func sensitive(name string) bool {
	parts := words(name)
	for _, word := range parts {
		switch word {
		case "token", "tokens", "secret", "secrets", "password", "passwords", "passwd", "pat", "authorization", "jwt", "cookie", "cookies":
			return true
		}
	}
	joined := strings.Join(parts, "")
	for _, fragment := range []string{"token", "secret", "password", "passwd", "privatekey", "authorization"} {
		if strings.Contains(joined, fragment) {
			return true
		}
	}
	return false
}

func receiverName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return receiverName(e.X) + "." + e.Sel.Name
	case *ast.CallExpr:
		return receiverName(e.Fun)
	}
	return ""
}

func outputCall(call *ast.CallExpr, imps map[string]string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		// Dot imports of output packages remain covered.
		id, yes := call.Fun.(*ast.Ident)
		if !yes {
			return false
		}
		return outputMethod(imps["."], id.Name)
	}
	if id, yes := sel.X.(*ast.Ident); yes && outputMethod(imps[id.Name], sel.Sel.Name) {
		return true
	}
	receiver := strings.ToLower(receiverName(sel.X))
	for alias, path := range imps {
		if strings.Contains(path, "audit") && (receiver == strings.ToLower(alias) || strings.HasPrefix(receiver, strings.ToLower(alias)+".")) {
			return true
		}
	}
	// Cover common logger/audit instances without requiring packages to compile.
	if strings.Contains(receiver, "audit") {
		return true
	}
	return (strings.Contains(receiver, "log") || strings.Contains(receiver, "logger")) && outputMethod("log/slog", sel.Sel.Name) ||
		strings.Contains(receiver, "log") && outputMethod("log", sel.Sel.Name)
}

func outputMethod(path, method string) bool {
	switch path {
	case "fmt":
		return strings.HasPrefix(method, "Print") || strings.HasPrefix(method, "Fprint")
	case "log":
		return strings.HasPrefix(method, "Print") || strings.HasPrefix(method, "Fatal") || strings.HasPrefix(method, "Panic") || method == "Output"
	case "log/slog":
		switch strings.TrimSuffix(method, "Context") {
		case "Debug", "Info", "Warn", "Error", "Log", "LogAttrs", "With", "Group":
			return true
		}
	}
	return false
}

func sensitiveArg(arg ast.Expr) token.Pos {
	var found token.Pos
	ast.Inspect(arg, func(node ast.Node) bool {
		if found.IsValid() {
			return false
		}
		switch n := node.(type) {
		case *ast.Ident:
			if sensitive(n.Name) {
				found = n.Pos()
			}
		case *ast.IndexExpr:
			if lit, ok := n.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if value, err := strconv.Unquote(lit.Value); err == nil && sensitive(value) {
					found = lit.Pos()
				}
			}
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Get" || sel.Sel.Name == "Values" || sel.Sel.Name == "Peek" || sel.Sel.Name == "Lookup") && len(n.Args) > 0 {
				if lit, ok := n.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if value, err := strconv.Unquote(lit.Value); err == nil && sensitive(value) {
						found = lit.Pos()
					}
				}
			}
		}
		return !found.IsValid()
	})
	return found
}

func checkLogs(root string) bool {
	paths, err := goFiles(root)
	if err != nil {
		fmt.Println("ERROR logs:", err)
		return false
	}
	if len(paths) == 0 {
		fmt.Println("SKIP logs: no first-party Go source or tests")
		return true
	}
	return scanGo(root, "logs", paths, func(positions *token.FileSet, file *ast.File, imps map[string]string) bool {
		ok := true
		ast.Inspect(file, func(node ast.Node) bool {
			call, yes := node.(*ast.CallExpr)
			if !yes || !outputCall(call, imps) {
				return true
			}
			for _, arg := range call.Args {
				if at := sensitiveArg(arg); at.IsValid() {
					pos := positions.Position(at)
					fmt.Printf("%s:%d: SENSITIVE_OUTPUT: sensitive identifier or header accessor in log/audit/output argument\n", relative(root, pos.Filename), pos.Line)
					ok = false
					break
				}
			}
			return true
		})
		return ok
	})
}

var unfinished = regexp.MustCompile(`(?i)\b(TODO|FIXME|TBD|WIP|placeholder|unimplemented)\b|not[ -]+(yet[ -]+)?implemented|not[ -]+yet[ -]+supported|coming[ -]+soon|planned[ -]+feature|will[ -]+(support|be[ -]+implemented)|未实现|待实现|尚未实现|计划实现|规划中|开发中|待开发|阻塞中|占位|即将支持|未来支持|后续支持`)

func checkDocs(root string) bool {
	if done, ok := absent(root, "docs", "docs"); done {
		return ok
	}
	ok, count := true, 0
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if relative(root, path) == "docs/internal" {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".md", ".markdown", ".txt", ".rst", ".adoc", ".html", ".htm":
		default:
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("public documentation symlink is not scanned: %s", path)
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		count++
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 4*1024*1024)
		for line := 1; scanner.Scan(); line++ {
			if unfinished.MatchString(scanner.Text()) {
				// Deliberately omit source text: diagnostics must not leak values.
				fmt.Printf("%s:%d: PUBLIC_DOC_UNIMPLEMENTED: unfinished-feature marker; move process/design text to docs/internal/\n", relative(root, path), line)
				ok = false
			}
		}
		return scanner.Err()
	})
	if err != nil {
		fmt.Println("ERROR docs:", err)
		return false
	}
	if ok {
		fmt.Printf("PASS docs: scanned %d public documents; docs/internal excluded\n", count)
	}
	return ok
}

func explanatory(group *ast.CommentGroup) bool {
	if group == nil {
		return false
	}
	for _, comment := range group.List {
		text := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(comment.Text, "//"), "/*"), "*/"))
		if text != "" && !strings.HasPrefix(text, "go:") && !strings.HasPrefix(text, "+build") && !strings.HasPrefix(text, "line ") && !strings.HasPrefix(text, "Code generated ") {
			return true
		}
	}
	return false
}

func checkHeaders(root string) bool {
	var paths []string
	for _, dir := range []string{"cmd", "internal"} {
		if done, ok := absent(root, dir, "headers"); done {
			if !ok {
				return false
			}
			continue
		}
		found, err := goFiles(filepath.Join(root, dir))
		if err != nil {
			fmt.Println("ERROR headers:", err)
			return false
		}
		paths = append(paths, found...)
	}
	if len(paths) == 0 {
		fmt.Println("SKIP headers: no core Go source or tests in cmd/ or internal/")
		return true
	}
	return scanGo(root, "headers", paths, func(positions *token.FileSet, file *ast.File, _ map[string]string) bool {
		if explanatory(file.Doc) {
			return true
		}
		for _, group := range file.Comments {
			if group.Pos() >= file.Package {
				break
			}
			for _, comment := range group.List {
				if strings.HasPrefix(comment.Text, "/*") && explanatory(group) {
					return true
				}
			}
		}
		pos := positions.Position(file.Package)
		fmt.Printf("%s:%d: FILE_HEADER: core Go file requires a leading block comment or explanatory comment immediately before package; build tags alone do not count\n", relative(root, pos.Filename), pos.Line)
		return false
	})
}

func command(root, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = root
	return cmd.CombinedOutput()
}

func runCheck(root, label, name string, args ...string) bool {
	fmt.Printf("RUN %s\n", label)
	out, err := command(root, name, args...)
	if len(out) > 0 {
		fmt.Print(string(out))
		if out[len(out)-1] != '\n' {
			fmt.Println()
		}
	}
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", label, err)
		return false
	}
	fmt.Printf("PASS %s\n", label)
	return true
}

func checkQuality(root string) bool {
	paths, err := goFiles(root)
	if err != nil {
		fmt.Println("ERROR quality:", err)
		return false
	}
	ok := true
	if _, err := os.Stat(filepath.Join(root, "go.mod")); errors.Is(err, os.ErrNotExist) {
		fmt.Println("SKIP go vet ./...: go.mod does not exist (Go packages not initialized)")
	} else if err != nil {
		fmt.Println("ERROR go vet ./...:", err)
		ok = false
	} else if len(paths) == 0 {
		fmt.Println("SKIP go vet ./...: no first-party Go packages")
	} else if !runCheck(root, "go vet ./...", "go", "vet", "./...") {
		ok = false
	}
	if len(paths) == 0 {
		fmt.Println("SKIP gofmt -l: no first-party Go source or tests")
	} else {
		fmt.Println("RUN gofmt -l (first-party .go files)")
		formatOK := true
		// Bounded batches also work within Windows command-line limits.
		for start := 0; start < len(paths); start += 50 {
			end := start + 50
			if end > len(paths) {
				end = len(paths)
			}
			args := append([]string{"-l"}, paths[start:end]...)
			out, err := command(root, "gofmt", args...)
			if err != nil || len(bytes.TrimSpace(out)) > 0 {
				fmt.Print(string(out))
				if err != nil {
					fmt.Printf("ERROR gofmt -l: %v\n", err)
				}
				formatOK = false
			}
		}
		if formatOK {
			fmt.Println("PASS gofmt -l")
		} else {
			fmt.Println("FAIL gofmt -l: format the listed files")
			ok = false
		}
	}
	if _, err := exec.LookPath("git"); err != nil {
		fmt.Println("ERROR git diff --check: Git executable is required")
		return false
	}
	gitRoot, err := command(root, "git", "rev-parse", "--show-toplevel")
	if err != nil {
		fmt.Println("SKIP git diff --check: ROOT is not in a Git working tree")
	} else {
		reported := filepath.Clean(strings.TrimSpace(string(gitRoot)))
		if !strings.EqualFold(filepath.ToSlash(reported), filepath.ToSlash(filepath.Clean(root))) {
			fmt.Println("SKIP git diff --check: ROOT is not the Git working-tree root")
		} else {
			if !runCheck(root, "git diff --check", "git", "diff", "--check") {
				ok = false
			}
			if !runCheck(root, "git diff --cached --check", "git", "diff", "--cached", "--check") {
				ok = false
			}
		}
	}
	return ok
}
