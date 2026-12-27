package tests

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

type uiTarget struct {
	name string
	dir  string
}

var uiTargets = []uiTarget{
	{name: "tray-webui", dir: "internal/webui/assets"},
	{name: "admin-webui", dir: "internal/control/server/static"},
}

type uiFile struct {
	rel     string
	ext     string
	content string
}

func collectUIFiles(t *testing.T, root, relDir string) []uiFile {
	t.Helper()
	absDir := filepath.Join(root, filepath.FromSlash(relDir))
	var files []uiFile
	err := filepath.WalkDir(absDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		switch ext {
		case ".html", ".css", ".js", ".svg":
		default:
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, uiFile{
			rel:     filepath.ToSlash(rel),
			ext:     ext,
			content: string(raw),
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", relDir, err)
	}
	if len(files) == 0 {
		t.Fatalf("no UI files found under %s", relDir)
	}
	return files
}

func stripCSSComments(s string) string {
	re := regexp.MustCompile(`(?s)/\*.*?\*/`)
	return re.ReplaceAllString(s, "")
}

func stripHTMLComments(s string) string {
	re := regexp.MustCompile(`(?s)<!--.*?-->`)
	return re.ReplaceAllString(s, "")
}

func stripJSComments(s string) string {
	block := regexp.MustCompile(`(?s)/\*.*?\*/`)
	s = block.ReplaceAllString(s, "")
	var out strings.Builder
	for line := range strings.SplitSeq(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			out.WriteByte('\n')
			continue
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}

func cleanForScan(f uiFile) string {
	switch f.ext {
	case ".css":
		return stripCSSComments(f.content)
	case ".html", ".svg":
		return stripHTMLComments(f.content)
	case ".js":
		return stripJSComments(f.content)
	default:
		return f.content
	}
}

func lineNumberAt(s string, idx int) int {
	if idx < 0 {
		return 1
	}
	if idx > len(s) {
		idx = len(s)
	}
	return strings.Count(s[:idx], "\n") + 1
}

func isZeroLengthToken(tok string) bool {
	tok = strings.ToLower(strings.TrimSpace(tok))
	switch tok {
	case "", "0", "0px", "0rem", "0em", "0%", "0vw", "0vh", "0pt", "none", "initial", "inherit", "unset":
		return true
	}
	return false
}

func isZeroBorderRadiusValue(val string) bool {
	val = strings.ToLower(strings.TrimSpace(val))
	val = strings.TrimSpace(strings.TrimSuffix(val, "!important"))
	if val == "" {
		return true
	}
	for part := range strings.FieldsSeq(val) {
		if part == "/" {
			continue
		}
		if !isZeroLengthToken(part) {
			return false
		}
	}
	return true
}

func isZeroBorderSideValue(val string) bool {
	val = strings.ToLower(strings.TrimSpace(val))
	val = strings.TrimSpace(strings.TrimSuffix(val, "!important"))
	if val == "" || val == "none" || val == "0" || val == "0px" || val == "initial" || val == "inherit" || val == "unset" {
		return true
	}
	fields := strings.Fields(val)
	if len(fields) > 0 && isZeroLengthToken(fields[0]) {
		return true
	}
	for _, f := range fields {
		if f == "none" || f == "hidden" || f == "transparent" {
			return true
		}
	}
	return false
}

type zeroCurvesMatcher struct {
	borderRadiusCSS  *regexp.Regexp
	borderRadiusJS   *regexp.Regexp
	svgCircleEllipse *regexp.Regexp
	svgPathAttr      *regexp.Regexp
	svgPathJSAttr    *regexp.Regexp
	curvedPathCmd    *regexp.Regexp
	roundCapJoin     *regexp.Regexp
	radialGrad       *regexp.Regexp
	conicGrad        *regexp.Regexp
	svgRectRounded   *regexp.Regexp
}

func newZeroCurvesMatcher() zeroCurvesMatcher {
	return zeroCurvesMatcher{
		borderRadiusCSS:  regexp.MustCompile(`(?i)\bborder(?:-(?:top|bottom)-(?:left|right)|-(?:start|end)-(?:start|end))?-radius\s*:\s*([^;}"']+)`),
		borderRadiusJS:   regexp.MustCompile(`(?i)\.border(?:(?:Top|Bottom)(?:Left|Right)|(?:Start|End)(?:Start|End))?Radius\s*=\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`),
		svgCircleEllipse: regexp.MustCompile(`(?i)<\s*(circle|ellipse)\b`),
		svgPathAttr:      regexp.MustCompile(`(?i)<path\b[^>]*\bd\s*=\s*(?:"([^"]*)"|'([^']*)')`),
		svgPathJSAttr:    regexp.MustCompile(`(?i)setAttribute\(\s*["']d["']\s*,\s*["']([^"']*)["']\s*\)`),
		curvedPathCmd:    regexp.MustCompile(`[CcSsQqTtAa]`),
		roundCapJoin:     regexp.MustCompile(`(?i)\bstroke-(?:linecap|linejoin)\s*(?:=|:)\s*["']?\s*round\b`),
		radialGrad:       regexp.MustCompile(`(?i)\b(?:repeating-)?radial-gradient\s*\(`),
		conicGrad:        regexp.MustCompile(`(?i)\b(?:repeating-)?conic-gradient\s*\(`),
		svgRectRounded:   regexp.MustCompile(`(?i)<rect\b[^>]*\br[xy]\s*=\s*["']?\s*([0-9.]+)`),
	}
}

func (zm zeroCurvesMatcher) scanBorderAndGradient(rel, cleaned string) []string {
	var violations []string
	for _, m := range zm.borderRadiusCSS.FindAllStringSubmatchIndex(cleaned, -1) {
		if !isZeroBorderRadiusValue(cleaned[m[2]:m[3]]) {
			violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": non-zero border-radius: "+strings.TrimSpace(cleaned[m[0]:m[1]]))
		}
	}
	for _, m := range zm.borderRadiusJS.FindAllStringSubmatchIndex(cleaned, -1) {
		if !isZeroBorderRadiusValue(cleaned[m[2]:m[3]]) {
			violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": non-zero JS borderRadius: "+strings.TrimSpace(cleaned[m[0]:m[1]]))
		}
	}
	for _, m := range zm.roundCapJoin.FindAllStringIndex(cleaned, -1) {
		violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden round stroke cap/join: "+cleaned[m[0]:m[1]])
	}
	for _, m := range zm.radialGrad.FindAllStringIndex(cleaned, -1) {
		violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden radial-gradient")
	}
	for _, m := range zm.conicGrad.FindAllStringIndex(cleaned, -1) {
		violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden conic-gradient")
	}
	return violations
}

func (zm zeroCurvesMatcher) scanSVG(rel, cleaned string) []string {
	var violations []string
	for _, m := range zm.svgCircleEllipse.FindAllStringIndex(cleaned, -1) {
		violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden curved SVG element "+cleaned[m[0]:m[1]])
	}
	for _, m := range zm.svgPathAttr.FindAllStringSubmatchIndex(cleaned, -1) {
		d := ""
		if m[2] >= 0 {
			d = cleaned[m[2]:m[3]]
		} else if m[4] >= 0 {
			d = cleaned[m[4]:m[5]]
		}
		if cmd := zm.curvedPathCmd.FindString(d); cmd != "" {
			violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": curved SVG path command "+cmd+" in d=\""+d+"\"")
		}
	}
	for _, m := range zm.svgPathJSAttr.FindAllStringSubmatchIndex(cleaned, -1) {
		d := cleaned[m[2]:m[3]]
		if cmd := zm.curvedPathCmd.FindString(d); cmd != "" {
			violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": curved JS SVG path command "+cmd+" in d=\""+d+"\"")
		}
	}
	for _, m := range zm.svgRectRounded.FindAllStringSubmatchIndex(cleaned, -1) {
		num := cleaned[m[2]:m[3]]
		if num != "0" && num != "0.0" {
			violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": rounded SVG rect rx/ry="+num)
		}
	}
	return violations
}

func TestDesignQAZeroCurves(t *testing.T) {
	root := repoRoot(t)
	zm := newZeroCurvesMatcher()

	for _, tgt := range uiTargets {
		t.Run(tgt.name, func(t *testing.T) {
			files := collectUIFiles(t, root, tgt.dir)
			var violations []string
			for _, f := range files {
				cleaned := cleanForScan(f)
				violations = append(violations, zm.scanBorderAndGradient(f.rel, cleaned)...)
				violations = append(violations, zm.scanSVG(f.rel, cleaned)...)
			}
			if len(violations) > 0 {
				t.Fatalf("%s has %d zero-curve violations:\n%s", tgt.name, len(violations), strings.Join(violations, "\n"))
			}
		})
	}
}

type zeroDividersMatcher struct {
	hrTag          *regexp.Regexp
	borderSideCSS  *regexp.Regexp
	borderSideJS   *regexp.Regexp
	cssBlock       *regexp.Regexp
	hairlineHeight *regexp.Regexp
	linearGrad     *regexp.Regexp
	srOnly         *regexp.Regexp
}

func newZeroDividersMatcher() zeroDividersMatcher {
	return zeroDividersMatcher{
		hrTag:          regexp.MustCompile(`(?i)<\s*hr\b`),
		borderSideCSS:  regexp.MustCompile(`(?i)\bborder-(?:top|bottom|block-start|block-end)(?:-width)?\s*:\s*([^;}"']+)`),
		borderSideJS:   regexp.MustCompile(`(?i)\.border(?:Top|Bottom|BlockStart|BlockEnd)(?:Width)?\s*=\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`),
		cssBlock:       regexp.MustCompile(`(?s)([^{}]+)\{([^{}]+)\}`),
		hairlineHeight: regexp.MustCompile(`(?i)\bheight\s*:\s*(1|2)px\b`),
		linearGrad:     regexp.MustCompile(`(?i)linear-gradient\s*\(`),
		srOnly:         regexp.MustCompile(`(?i)sr-only|visually-hidden|screen-reader|clip\s*:`),
	}
}

func (dm zeroDividersMatcher) scanCSSBlocks(rel, cleaned string) []string {
	var violations []string
	for _, bm := range dm.cssBlock.FindAllStringSubmatchIndex(cleaned, -1) {
		sel := strings.TrimSpace(cleaned[bm[2]:bm[3]])
		body := cleaned[bm[4]:bm[5]]
		if !dm.hairlineHeight.MatchString(body) || dm.srOnly.MatchString(sel) || dm.srOnly.MatchString(body) {
			continue
		}
		lowSel := strings.ToLower(sel)
		if dm.linearGrad.MatchString(body) && !strings.Contains(lowSel, "divider") && !strings.Contains(lowSel, "separator") {
			continue
		}
		lowBody := strings.ToLower(body)
		if strings.Contains(lowSel, "divider") || strings.Contains(lowSel, "separator") ||
			strings.Contains(lowSel, "rule") || strings.Contains(lowBody, "background") {
			violations = append(violations, rel+":"+itoa(lineNumberAt(cleaned, bm[0]))+": suspicious horizontal 1px/2px separator bar in selector "+sel)
		}
	}
	return violations
}

func (dm zeroDividersMatcher) scanFile(f uiFile) []string {
	cleaned := cleanForScan(f)
	var violations []string
	for _, m := range dm.hrTag.FindAllStringIndex(cleaned, -1) {
		violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden <hr> element")
	}
	for _, m := range dm.borderSideCSS.FindAllStringSubmatchIndex(cleaned, -1) {
		if !isZeroBorderSideValue(cleaned[m[2]:m[3]]) {
			violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden horizontal border rule: "+strings.TrimSpace(cleaned[m[0]:m[1]]))
		}
	}
	for _, m := range dm.borderSideJS.FindAllStringSubmatchIndex(cleaned, -1) {
		if !isZeroBorderSideValue(cleaned[m[2]:m[3]]) {
			violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden JS horizontal border rule: "+strings.TrimSpace(cleaned[m[0]:m[1]]))
		}
	}
	if f.ext == ".css" {
		violations = append(violations, dm.scanCSSBlocks(f.rel, cleaned)...)
	}
	return violations
}

func TestDesignQAZeroHorizontalDividers(t *testing.T) {
	root := repoRoot(t)
	dm := newZeroDividersMatcher()

	for _, tgt := range uiTargets {
		t.Run(tgt.name, func(t *testing.T) {
			files := collectUIFiles(t, root, tgt.dir)
			var violations []string
			for _, f := range files {
				violations = append(violations, dm.scanFile(f)...)
			}
			if len(violations) > 0 {
				t.Fatalf("%s has %d zero-horizontal-divider violations:\n%s", tgt.name, len(violations), strings.Join(violations, "\n"))
			}
		})
	}
}

func TestDesignQANoVirtualKeyboard(t *testing.T) {
	root := repoRoot(t)

	forbiddenFiles := []string{
		"internal/webui/vkb.go",
		"internal/webui/assets/vkb.js",
		"internal/control/server/static/vkb.js",
	}
	for _, rel := range forbiddenFiles {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Stat(abs); err == nil {
			t.Errorf("forbidden virtual keyboard file still exists: %s", rel)
		}
	}

	vkbRefRe := regexp.MustCompile(`(?i)\bvkb\b|virtual[\s_-]*keyboard|key[\s_-]*translator|fisher[\s_-]*yates|95[\s_-]*slot|NewKeyTranslator|VirtualKeyboardAssets|PhysicalForSlot`)
	var violations []string

	walkRepoFiles(t, root, func(rel, abs string) {
		if rel == "tests/design_qa_test.go" || strings.HasSuffix(rel, "_test.go") {
			return
		}
		ext := strings.ToLower(filepath.Ext(rel))
		switch ext {
		case ".go", ".html", ".css", ".js", ".svg", ".md":
		default:
			return
		}
		raw, err := os.ReadFile(abs)
		if err != nil {
			t.Errorf("read %s: %v", rel, err)
			return
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			if m := vkbRefRe.FindString(line); m != "" {
				violations = append(violations, rel+":"+itoa(i+1)+": forbidden virtual keyboard reference: "+m)
			}
		}
	})

	if len(violations) > 0 {
		t.Fatalf("found %d virtual keyboard references:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

type motionCSPHygieneMatcher struct {
	transitionAll *regexp.Regexp
	reducedMotion *regexp.Regexp
	externalRef   *regexp.Regexp
	localPath     *regexp.Regexp
	passwordInput *regexp.Regexp
	emDash        []byte
}

func newMotionCSPHygieneMatcher() motionCSPHygieneMatcher {
	return motionCSPHygieneMatcher{
		transitionAll: regexp.MustCompile(`(?i)\btransition(?:-property)?\s*:\s*[^;}]*\ball\b`),
		reducedMotion: regexp.MustCompile(`(?i)@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)`),
		externalRef:   regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']https?://[^"']+["']|@import\s+(?:url\(\s*)?["']?https?://|url\(\s*["']?https?://`),
		localPath:     regexp.MustCompile(`/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+`),
		passwordInput: regexp.MustCompile(`(?i)<input\b[^>]*type\s*=\s*["']password["']`),
		emDash:        []byte("\u2014"),
	}
}

func (mm motionCSPHygieneMatcher) scanFile(f uiFile) ([]string, string) {
	var violations []string
	if bytes.Contains([]byte(f.content), mm.emDash) {
		for i, line := range strings.Split(f.content, "\n") {
			if strings.Contains(line, "\u2014") {
				violations = append(violations, f.rel+":"+itoa(i+1)+": contains prohibited em-dash (U+2014)")
			}
		}
	}
	if m := mm.localPath.FindStringIndex(f.content); m != nil {
		violations = append(violations, f.rel+":"+itoa(lineNumberAt(f.content, m[0]))+": local path leak: "+f.content[m[0]:m[1]])
	}
	cleaned := cleanForScan(f)
	for _, m := range mm.transitionAll.FindAllStringIndex(cleaned, -1) {
		violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden transition: all")
	}
	for _, m := range mm.externalRef.FindAllStringIndex(cleaned, -1) {
		violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": external URL violates CSP default-src 'self': "+cleaned[m[0]:m[1]])
	}
	return violations, cleaned
}

func TestDesignQAMotionCSPAndHygiene(t *testing.T) {
	root := repoRoot(t)
	mm := newMotionCSPHygieneMatcher()

	for _, tgt := range uiTargets {
		t.Run(tgt.name, func(t *testing.T) {
			files := collectUIFiles(t, root, tgt.dir)
			var violations []string
			var combinedCSS, combinedHTML strings.Builder

			for _, f := range files {
				fv, cleaned := mm.scanFile(f)
				violations = append(violations, fv...)
				switch f.ext {
				case ".css":
					combinedCSS.WriteString(cleaned)
					combinedCSS.WriteByte('\n')
				case ".html":
					combinedHTML.WriteString(cleaned)
					combinedHTML.WriteByte('\n')
				}
			}

			if !mm.reducedMotion.MatchString(combinedCSS.String()) {
				violations = append(violations, tgt.dir+": missing @media (prefers-reduced-motion: reduce)")
			}
			if !mm.passwordInput.MatchString(combinedHTML.String()) {
				violations = append(violations, tgt.dir+": missing <input type=\"password\"> field")
			}

			if len(violations) > 0 {
				t.Fatalf("%s has %d motion/CSP/hygiene violations:\n%s", tgt.name, len(violations), strings.Join(violations, "\n"))
			}
		})
	}
}

func TestDesignQADesignSystemFidelity(t *testing.T) {
	root := repoRoot(t)

	surfaceTokenRe := regexp.MustCompile(`--md-sys-color-surface(?:-container(?:-(?:lowest|low|high|highest))?)?\s*:`)
	darkThemeRe := regexp.MustCompile(`(?i)prefers-color-scheme\s*:\s*dark|data-theme\s*=\s*["']?dark["']?|\.dark\b`)
	lightThemeRe := regexp.MustCompile(`(?i)prefers-color-scheme\s*:\s*light|data-theme\s*=\s*["']?light["']?|:root\b`)
	linearEnergyRe := regexp.MustCompile(`(?i)linear-gradient\s*\(`)
	energyAccentHexRe := regexp.MustCompile(`(?i)#5b7cff|#22b8cf|#8b7cf6`)

	for _, tgt := range uiTargets {
		t.Run(tgt.name, func(t *testing.T) {
			files := collectUIFiles(t, root, tgt.dir)
			var combinedCSS strings.Builder
			for _, f := range files {
				if f.ext == ".css" {
					combinedCSS.WriteString(cleanForScan(f))
					combinedCSS.WriteByte('\n')
				}
			}
			css := combinedCSS.String()
			var violations []string

			surfaceMatches := surfaceTokenRe.FindAllString(css, -1)
			if len(surfaceMatches) < 4 {
				violations = append(violations, tgt.dir+": expected at least 4 M3 Expressive --md-sys-color-surface* token declarations, found "+itoa(len(surfaceMatches)))
			}
			if !strings.Contains(css, "--md-sys-color-surface-container") {
				violations = append(violations, tgt.dir+": missing --md-sys-color-surface-container* tonal surface tokens")
			}
			if !lightThemeRe.MatchString(css) {
				violations = append(violations, tgt.dir+": missing light theme token declarations")
			}
			if !darkThemeRe.MatchString(css) {
				violations = append(violations, tgt.dir+": missing dark theme token declarations")
			}
			if !linearEnergyRe.MatchString(css) {
				violations = append(violations, tgt.dir+": missing Google AI Era linear-gradient energy accent")
			}
			if !energyAccentHexRe.MatchString(css) {
				violations = append(violations, tgt.dir+": missing Google AI Era luminous accent palette (#5B7CFF / #22B8CF / #8B7CF6)")
			}

			if len(violations) > 0 {
				t.Fatalf("%s has %d design-system fidelity violations:\n%s", tgt.name, len(violations), strings.Join(violations, "\n"))
			}
		})
	}
}

func checkClothoidSourceSignals(dir, js, css string) []string {
	lowJS := strings.ToLower(js)
	lowCSS := strings.ToLower(css)
	var violations []string
	if !strings.Contains(lowJS, "fresnel") {
		violations = append(violations, dir+": missing Fresnel transcendental integral sampler")
	}
	if !strings.Contains(lowJS, "math.cos") || !strings.Contains(lowJS, "math.sin") || !strings.Contains(lowJS, "math.pi") {
		violations = append(violations, dir+": Fresnel quadrature must evaluate Math.cos/Math.sin with Math.PI")
	}
	if !strings.Contains(js, "ResizeObserver") {
		violations = append(violations, dir+": missing ResizeObserver for aspect-ratio-preserving clothoid pixel sampling")
	}
	if !strings.Contains(lowJS, "clippath") && !strings.Contains(lowJS, "clip-path") && !strings.Contains(lowCSS, "clip-path") {
		violations = append(violations, dir+": missing clip-path: polygon(...) clothoid contour application")
	}
	if !strings.Contains(lowJS, "polygon(") && !strings.Contains(lowCSS, "polygon(") {
		violations = append(violations, dir+": missing polygon(...) sampled contour output")
	}
	return violations
}

func checkClothoidNodeQuadrature(dir, clothoidPath string) []string {
	if _, err := os.Stat(clothoidPath); err != nil {
		return []string{dir + ": missing clothoid.js Fresnel quadrature module"}
	}
	if _, err := exec.LookPath("node"); err != nil {
		return nil
	}
	script := `const m = require(process.argv[1]);
const r = m.fresnelCS(1.0);
const errC = Math.abs(r.c - 0.7798934004);
const errS = Math.abs(r.s - 0.4382591474);
const poly = typeof m.buildClothoidPolygonCSS === 'function' ? m.buildClothoidPolygonCSS(240, 48, 12) : '';
const pts = poly.startsWith('polygon(') ? poly.slice(8, -1).split(',').length : 0;
console.log([r.c, r.s, errC, errS, pts].join(','));`
	out, err := exec.Command("node", "-e", script, clothoidPath).CombinedOutput()
	if err != nil {
		return []string{dir + ": node Fresnel quadrature check failed: " + err.Error() + " (" + strings.TrimSpace(string(out)) + ")"}
	}
	parts := strings.Split(strings.TrimSpace(string(out)), ",")
	if len(parts) != 5 {
		return []string{dir + ": unexpected Fresnel check output: " + strings.TrimSpace(string(out))}
	}
	errC, e1 := strconv.ParseFloat(parts[2], 64)
	errS, e2 := strconv.ParseFloat(parts[3], 64)
	pts, e3 := strconv.Atoi(parts[4])
	if e1 != nil || e2 != nil || e3 != nil {
		return []string{dir + ": failed parsing Fresnel check output: " + strings.TrimSpace(string(out))}
	}
	var violations []string
	if errC >= 1e-6 || errS >= 1e-6 {
		violations = append(violations, dir+": Fresnel quadrature accuracy out of bounds: errC="+parts[2]+" errS="+parts[3])
	}
	if pts > 0 && pts < 64 {
		violations = append(violations, dir+": clothoid contour has fewer than 64 vertices: "+parts[4])
	}
	return violations
}

func TestDesignQAFresnelClothoidSampler(t *testing.T) {
	root := repoRoot(t)

	for _, tgt := range uiTargets {
		t.Run(tgt.name, func(t *testing.T) {
			files := collectUIFiles(t, root, tgt.dir)
			var combinedJS, combinedCSS strings.Builder
			for _, f := range files {
				cleaned := cleanForScan(f)
				switch f.ext {
				case ".js":
					combinedJS.WriteString(cleaned)
					combinedJS.WriteByte('\n')
				case ".css":
					combinedCSS.WriteString(cleaned)
					combinedCSS.WriteByte('\n')
				}
			}
			var violations []string
			violations = append(violations, checkClothoidSourceSignals(tgt.dir, combinedJS.String(), combinedCSS.String())...)
			clothoidPath := filepath.Join(root, filepath.FromSlash(tgt.dir), "clothoid.js")
			violations = append(violations, checkClothoidNodeQuadrature(tgt.dir, clothoidPath)...)
			if len(violations) > 0 {
				t.Fatalf("%s has %d Fresnel clothoid violations:\n%s", tgt.name, len(violations), strings.Join(violations, "\n"))
			}
		})
	}
}
