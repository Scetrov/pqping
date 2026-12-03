package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

func colorAllowed(terminal bool, termType, noColor string) bool {
	return terminal && termType != "" && termType != "dumb" && noColor == ""
}

const headingBold = "1"

type displayOptions struct {
	width int // Zero means redirected output, without a screen width limit.
	color bool
}

func displayFor(w io.Writer) displayOptions {
	f, ok := w.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return displayOptions{}
	}
	width, _, err := term.GetSize(int(f.Fd()))
	if err != nil || width <= 0 {
		width = 80
	}
	return displayOptions{width: width, color: colorAllowed(true, os.Getenv("TERM"), os.Getenv("NO_COLOR"))}
}

func displayField(s string) string {
	if s == "" {
		return "unavailable"
	}
	// Escape control, nonprinting and non-ASCII characters before width calculation.
	quoted := strconv.QuoteToASCII(s)
	return quoted[1 : len(quoted)-1]
}

func render(w io.Writer, e endpoint, r report, opts displayOptions) {
	target := displayField(e.authority())
	auth := "Signature scheme"
	if e.scheme == "ssh" {
		auth = "Host key type"
	}
	rows := [][]string{{"Attempt", "Verdict", "Time (UTC)", "KEX policy", "Protocol", "Negotiated KEX", "Cipher", "Identity", auth, "Outcome"}}
	row := func(name, verdict string, a attempt) []string {
		stamp := ""
		if !a.when.IsZero() {
			stamp = a.when.UTC().Format(time.RFC3339)
		}
		return []string{name, verdict, displayField(stamp), displayField(a.offer), displayField(a.protocol), displayField(a.kex),
			displayField(a.cipher), displayField(a.identityState), displayField(a.authAlgorithm), displayField(string(a.outcome))}
	}
	rows = append(rows, row("Strict", r.verdict, r.strict))
	var details []evidenceField
	if r.diagnostic != nil {
		rows = append(rows, row("Diagnostic", "-", *r.diagnostic))
		details = r.diagnostic.peerDetails
	}
	const gap = 2
	widths := make([]int, len(rows[0]))
	for _, cells := range rows {
		for col, value := range cells {
			widths[col] = max(widths[col], len(value))
		}
	}
	tableWidth := gap * (len(widths) - 1)
	for _, width := range widths {
		tableWidth += width
	}
	code := verdictColor(r.verdict, opts.color)
	heading := ""
	if opts.color {
		heading = headingBold
	}
	if opts.width > 0 && max(tableWidth, len("Target: ")+len(target)) > opts.width {
		renderList(w, target, rows, details, opts.width, heading, code)
		return
	}
	fmt.Fprintf(w, "%s %s\n", styled("Target:", heading), target)
	for line, cells := range rows {
		for col, value := range cells {
			if line == 0 || col == 0 {
				value = styled(value, heading)
			} else if line == 1 && col == 1 {
				value = styled(value, code)
			}
			fmt.Fprint(w, value)
			if col < len(cells)-1 {
				fmt.Fprint(w, strings.Repeat(" ", widths[col]-len(cells[col])+gap))
			}
		}
		fmt.Fprintln(w)
	}
	if len(details) > 0 {
		fmt.Fprintln(w)
		writePeerDetails(w, "Diagnostic peer evidence", details, 0, opts.width, heading)
	}
}

func verdictColor(verdict string, enabled bool) string {
	if enabled {
		switch verdict {
		case pass:
			return "32"
		case fail:
			return "31"
		case inconclusive:
			return "33"
		}
	}
	return ""
}

func styled(text, code string) string {
	if code == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func renderList(w io.Writer, target string, rows [][]string, details []evidenceField, width int, heading, code string) {
	writeListField(w, "Target", target, 0, width, heading, "")
	for i, row := range rows[1:] {
		fmt.Fprintln(w)
		writeListLines(w, row[0], 0, width, heading)
		for col := 1; col < len(row); col++ {
			if i == 0 && col == 1 {
				writeListField(w, rows[0][col], row[col], 2, width, heading, code)
			} else if col != 1 { // The diagnostic has no verdict.
				writeListField(w, rows[0][col], row[col], 2, width, heading, "")
			}
		}
		if i == 1 && len(details) > 0 {
			writePeerDetails(w, "Peer evidence", details, 2, width, heading)
		}
	}
}

func writePeerDetails(w io.Writer, title string, details []evidenceField, indent, width int, heading string) {
	writeListLines(w, title+":", indent, width, heading)
	for _, field := range details {
		writeListField(w, displayField(field.label), displayField(field.value), indent+2, width, heading, "")
	}
}

func writeListField(w io.Writer, label, value string, indent, width int, heading, color string) {
	if width > 0 {
		indent = min(indent, width/4)
	}
	label += ":"
	if width <= 0 || indent+len(label)+1+len(value) <= width {
		fmt.Fprintln(w, strings.Repeat(" ", indent)+styled(label, heading)+" "+styled(value, color))
		return
	}
	writeListLines(w, label, indent, width, heading)
	writeListLines(w, value, indent+2, width, color)
}

// List fields are already escaped to ASCII. Prefer word breaks, but split long
// unspaced values explicitly so even a very narrow terminal receives bounded lines.
func writeListLines(w io.Writer, value string, indent, width int, code string) {
	if width <= 0 {
		fmt.Fprintln(w, strings.Repeat(" ", indent)+styled(value, code))
		return
	}
	indent = min(indent, width/4)
	margin := strings.Repeat(" ", indent)
	space := width - indent
	for len(value) > space {
		cut := space
		if i := strings.LastIndexByte(value[:space+1], ' '); i > 0 {
			cut = i
		}
		fmt.Fprintln(w, margin+styled(value[:cut], code))
		value = strings.TrimLeft(value[cut:], " ")
	}
	if value != "" {
		fmt.Fprintln(w, margin+styled(value, code))
	}
}
