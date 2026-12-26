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
	lines := strings.Split(s, "\n")
	for _, line := range lines {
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
	for _, part := range strings.Fields(val) {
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

func TestDesignQAZeroCurves(t *testing.T) {
	root := repoRoot(t)

	borderRadiusCSSRe := regexp.MustCompile(`(?i)\bborder(?:-(?:top|bottom)-(?:left|right)|-(?:start|end)-(?:start|end))?-radius\s*:\s*([^;}"']+)`)
	borderRadiusJSRe := regexp.MustCompile(`(?i)\.border(?:(?:Top|Bottom)(?:Left|Right)|(?:Start|End)(?:Start|End))?Radius\s*=\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	svgCircleEllipseRe := regexp.MustCompile(`(?i)<\s*(circle|ellipse)\b`)
	svgPathAttrRe := regexp.MustCompile(`(?i)<path\b[^>]*\bd\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	svgPathJSAttrRe := regexp.MustCompile(`(?i)setAttribute\(\s*["']d["']\s*,\s*["']([^"']*)["']\s*\)`)
	curvedPathCmdRe := regexp.MustCompile(`[CcSsQqTtAa]`)
	roundCapJoinRe := regexp.MustCompile(`(?i)\bstroke-(?:linecap|linejoin)\s*(?:=|:)\s*["']?\s*round\b`)
	radialGradRe := regexp.MustCompile(`(?i)\b(?:repeating-)?radial-gradient\s*\(`)
	conicGradRe := regexp.MustCompile(`(?i)\b(?:repeating-)?conic-gradient\s*\(`)
	svgRectRoundedRe := regexp.MustCompile(`(?i)<rect\b[^>]*\br[xy]\s*=\s*["']?\s*([0-9.]+)`)

	for _, tgt := range uiTargets {
		t.Run(tgt.name, func(t *testing.T) {
			files := collectUIFiles(t, root, tgt.dir)
			var violations []string

			for _, f := range files {
				cleaned := cleanForScan(f)

				for _, m := range borderRadiusCSSRe.FindAllStringSubmatchIndex(cleaned, -1) {
					val := cleaned[m[2]:m[3]]
					if !isZeroBorderRadiusValue(val) {
						violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": non-zero border-radius: "+strings.TrimSpace(cleaned[m[0]:m[1]]))
					}
				}
				for _, m := range borderRadiusJSRe.FindAllStringSubmatchIndex(cleaned, -1) {
					val := cleaned[m[2]:m[3]]
					if !isZeroBorderRadiusValue(val) {
						violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": non-zero JS borderRadius: "+strings.TrimSpace(cleaned[m[0]:m[1]]))
					}
				}
				for _, m := range svgCircleEllipseRe.FindAllStringIndex(cleaned, -1) {
					violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden curved SVG element "+cleaned[m[0]:m[1]])
				}
				for _, m := range svgPathAttrRe.FindAllStringSubmatchIndex(cleaned, -1) {
					d := ""
					if m[2] >= 0 {
						d = cleaned[m[2]:m[3]]
					} else if m[4] >= 0 {
						d = cleaned[m[4]:m[5]]
					}
					if cmd := curvedPathCmdRe.FindString(d); cmd != "" {
						violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": curved SVG path command "+cmd+" in d=\""+d+"\"")
					}
				}
				for _, m := range svgPathJSAttrRe.FindAllStringSubmatchIndex(cleaned, -1) {
					d := cleaned[m[2]:m[3]]
					if cmd := curvedPathCmdRe.FindString(d); cmd != "" {
						violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": curved JS SVG path command "+cmd+" in d=\""+d+"\"")
					}
				}
				for _, m := range svgRectRoundedRe.FindAllStringSubmatchIndex(cleaned, -1) {
					num := cleaned[m[2]:m[3]]
					if num != "0" && num != "0.0" {
						violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": rounded SVG rect rx/ry="+num)
					}
				}
				for _, m := range roundCapJoinRe.FindAllStringIndex(cleaned, -1) {
					violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden round stroke cap/join: "+cleaned[m[0]:m[1]])
				}
				for _, m := range radialGradRe.FindAllStringIndex(cleaned, -1) {
					violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden radial-gradient")
				}
				for _, m := range conicGradRe.FindAllStringIndex(cleaned, -1) {
					violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden conic-gradient")
				}
			}

			if len(violations) > 0 {
				t.Fatalf("%s has %d zero-curve violations:\n%s", tgt.name, len(violations), strings.Join(violations, "\n"))
			}
		})
	}
}

func TestDesignQAZeroHorizontalDividers(t *testing.T) {
	root := repoRoot(t)

	hrTagRe := regexp.MustCompile(`(?i)<\s*hr\b`)
	borderSideCSSRe := regexp.MustCompile(`(?i)\bborder-(?:top|bottom|block-start|block-end)(?:-width)?\s*:\s*([^;}"']+)`)
	borderSideJSRe := regexp.MustCompile(`(?i)\.border(?:Top|Bottom|BlockStart|BlockEnd)(?:Width)?\s*=\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	cssBlockRe := regexp.MustCompile(`(?s)([^{}]+)\{([^{}]+)\}`)
	hairlineHeightRe := regexp.MustCompile(`(?i)\bheight\s*:\s*(1|2)px\b`)
	linearGradRe := regexp.MustCompile(`(?i)linear-gradient\s*\(`)
	srOnlyRe := regexp.MustCompile(`(?i)sr-only|visually-hidden|screen-reader|clip\s*:`)

	for _, tgt := range uiTargets {
		t.Run(tgt.name, func(t *testing.T) {
			files := collectUIFiles(t, root, tgt.dir)
			var violations []string

			for _, f := range files {
				cleaned := cleanForScan(f)

				for _, m := range hrTagRe.FindAllStringIndex(cleaned, -1) {
					violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden <hr> element")
				}
				for _, m := range borderSideCSSRe.FindAllStringSubmatchIndex(cleaned, -1) {
					val := cleaned[m[2]:m[3]]
					if !isZeroBorderSideValue(val) {
						violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden horizontal border rule: "+strings.TrimSpace(cleaned[m[0]:m[1]]))
					}
				}
				for _, m := range borderSideJSRe.FindAllStringSubmatchIndex(cleaned, -1) {
					val := cleaned[m[2]:m[3]]
					if !isZeroBorderSideValue(val) {
						violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden JS horizontal border rule: "+strings.TrimSpace(cleaned[m[0]:m[1]]))
					}
				}

				if f.ext == ".css" {
					for _, bm := range cssBlockRe.FindAllStringSubmatchIndex(cleaned, -1) {
						sel := strings.TrimSpace(cleaned[bm[2]:bm[3]])
						body := cleaned[bm[4]:bm[5]]
						if !hairlineHeightRe.MatchString(body) {
							continue
						}
						if srOnlyRe.MatchString(sel) || srOnlyRe.MatchString(body) {
							continue
						}
						// Allow crisp luminous AI Era linear energy bars (linear-gradient).
						if linearGradRe.MatchString(body) && !strings.Contains(strings.ToLower(sel), "divider") && !strings.Contains(strings.ToLower(sel), "separator") {
							continue
						}
						lowSel := strings.ToLower(sel)
						lowBody := strings.ToLower(body)
						if strings.Contains(lowSel, "divider") ||
							strings.Contains(lowSel, "separator") ||
							strings.Contains(lowSel, "rule") ||
							strings.Contains(lowBody, "background") {
							violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, bm[0]))+": suspicious horizontal 1px/2px separator bar in selector "+sel)
						}
					}
				}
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

func TestDesignQAMotionCSPAndHygiene(t *testing.T) {
	root := repoRoot(t)

	transitionAllRe := regexp.MustCompile(`(?i)\btransition(?:-property)?\s*:\s*[^;}]*\ball\b`)
	reducedMotionRe := regexp.MustCompile(`(?i)@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)`)
	externalRefRe := regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']https?://[^"']+["']|@import\s+(?:url\(\s*)?["']?https?://|url\(\s*["']?https?://`)
	localPathRe := regexp.MustCompile(`/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+`)
	emDash := []byte("\u2014")
	passwordInputRe := regexp.MustCompile(`(?i)<input\b[^>]*type\s*=\s*["']password["']`)

	for _, tgt := range uiTargets {
		t.Run(tgt.name, func(t *testing.T) {
			files := collectUIFiles(t, root, tgt.dir)
			var violations []string
			var combinedCSS, combinedHTML strings.Builder

			for _, f := range files {
				if bytes.Contains([]byte(f.content), emDash) {
					lines := strings.Split(f.content, "\n")
					for i, line := range lines {
						if strings.Contains(line, "\u2014") {
							violations = append(violations, f.rel+":"+itoa(i+1)+": contains prohibited em-dash (U+2014)")
						}
					}
				}

				if m := localPathRe.FindStringIndex(f.content); m != nil {
					violations = append(violations, f.rel+":"+itoa(lineNumberAt(f.content, m[0]))+": local path leak: "+f.content[m[0]:m[1]])
				}

				cleaned := cleanForScan(f)
				for _, m := range transitionAllRe.FindAllStringIndex(cleaned, -1) {
					violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": forbidden transition: all")
				}
				for _, m := range externalRefRe.FindAllStringIndex(cleaned, -1) {
					violations = append(violations, f.rel+":"+itoa(lineNumberAt(cleaned, m[0]))+": external URL violates CSP default-src 'self': "+cleaned[m[0]:m[1]])
				}

				switch f.ext {
				case ".css":
					combinedCSS.WriteString(cleaned)
					combinedCSS.WriteByte('\n')
				case ".html":
					combinedHTML.WriteString(cleaned)
					combinedHTML.WriteByte('\n')
				}
			}

			css := combinedCSS.String()
			html := combinedHTML.String()

			if !reducedMotionRe.MatchString(css) {
				violations = append(violations, tgt.dir+": missing @media (prefers-reduced-motion: reduce)")
			}

			if !passwordInputRe.MatchString(html) {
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
			js := combinedJS.String()
			css := combinedCSS.String()
			lowJS := strings.ToLower(js)
			var violations []string

			if !strings.Contains(lowJS, "fresnel") {
				violations = append(violations, tgt.dir+": missing Fresnel transcendental integral sampler")
			}
			if !strings.Contains(lowJS, "math.cos") || !strings.Contains(lowJS, "math.sin") || !strings.Contains(lowJS, "math.pi") {
				violations = append(violations, tgt.dir+": Fresnel quadrature must evaluate Math.cos/Math.sin with Math.PI")
			}
			if !strings.Contains(js, "ResizeObserver") {
				violations = append(violations, tgt.dir+": missing ResizeObserver for aspect-ratio-preserving clothoid pixel sampling")
			}
			if !strings.Contains(lowJS, "clippath") && !strings.Contains(lowJS, "clip-path") && !strings.Contains(strings.ToLower(css), "clip-path") {
				violations = append(violations, tgt.dir+": missing clip-path: polygon(...) clothoid contour application")
			}
			if !strings.Contains(lowJS, "polygon(") && !strings.Contains(strings.ToLower(css), "polygon(") {
				violations = append(violations, tgt.dir+": missing polygon(...) sampled contour output")
			}

			clothoidPath := filepath.Join(root, filepath.FromSlash(tgt.dir), "clothoid.js")
			if _, err := os.Stat(clothoidPath); err != nil {
				violations = append(violations, tgt.dir+": missing clothoid.js Fresnel quadrature module")
			} else if _, err := exec.LookPath("node"); err == nil {
				script := `const m = require(process.argv[1]);
const r = m.fresnelCS(1.0);
const errC = Math.abs(r.c - 0.7798934004);
const errS = Math.abs(r.s - 0.4382591474);
const poly = typeof m.buildClothoidPolygonCSS === 'function' ? m.buildClothoidPolygonCSS(240, 48, 12) : '';
const pts = poly.startsWith('polygon(') ? poly.slice(8, -1).split(',').length : 0;
console.log([r.c, r.s, errC, errS, pts].join(','));`
				cmd := exec.Command("node", "-e", script, clothoidPath)
				out, err := cmd.CombinedOutput()
				if err != nil {
					violations = append(violations, tgt.dir+": node Fresnel quadrature check failed: "+err.Error()+" ("+strings.TrimSpace(string(out))+")")
				} else {
					parts := strings.Split(strings.TrimSpace(string(out)), ",")
					if len(parts) != 5 {
						violations = append(violations, tgt.dir+": unexpected Fresnel check output: "+strings.TrimSpace(string(out)))
					} else {
						errC, e1 := strconv.ParseFloat(parts[2], 64)
						errS, e2 := strconv.ParseFloat(parts[3], 64)
						pts, e3 := strconv.Atoi(parts[4])
						if e1 != nil || e2 != nil || e3 != nil {
							violations = append(violations, tgt.dir+": failed parsing Fresnel check output: "+strings.TrimSpace(string(out)))
						} else {
							if errC >= 1e-6 || errS >= 1e-6 {
								violations = append(violations, tgt.dir+": Fresnel quadrature accuracy out of bounds: errC="+parts[2]+" errS="+parts[3])
							}
							if pts > 0 && pts < 64 {
								violations = append(violations, tgt.dir+": clothoid contour has fewer than 64 vertices: "+parts[4])
							}
						}
					}
				}
			}

			if len(violations) > 0 {
				t.Fatalf("%s has %d Fresnel clothoid violations:\n%s", tgt.name, len(violations), strings.Join(violations, "\n"))
			}
		})
	}
}
