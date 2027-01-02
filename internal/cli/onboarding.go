package cli

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const envHelp = `Usage: cellglen env [--shell sh|fish|powershell|dotenv|json] [--profile NAME]

Print E2B, CellGlen, and TLS environment variables for the selected profile.

Examples:
  sh:         settings=$(cellglen env) && eval "$settings"; unset settings
  fish:       cellglen env --shell fish | source
  PowerShell: cellglen env --shell powershell | Out-String | Invoke-Expression

Use --shell dotenv with a .env reader that disables variable interpolation
(e.g. python-dotenv with interpolate=False). Do not source it as shell code.

Shell output unsets E2B_DOMAIN if the profile has no sandbox domain.
The dotenv and JSON formats omit it instead.

Stdout contains the management API key in every format. Do not log, share,
or write it to a file readable by others.
`

const caHelp = `Usage: cellglen ca path|print [--profile NAME]

  path    Print the profile's CA bundle path.
  print   Print the bundle's PEM certificates (never private keys).

Examples:
  cellglen ca path
  cellglen ca print --profile dev
`

var fishEnvEscaper = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// PowerShell also treats typographic single quotes as string delimiters.
var powershellEnvEscaper = strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’", "‚", "‚‚", "‛", "‛‛")
var dotenvEnvEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)

func onboardingError(diag io.Writer, code string, err error) int {
	if writeDiagError(diag, code, errorHint(err)) != nil {
		return 1
	}
	return 2
}

func runEnv(args []string, gf globalFlags, out, diag io.Writer) int {
	f := flags("env")
	shell := f.String("shell", "sh", "")
	if err := f.Parse(args); err != nil {
		return onboardingError(diag, "invalid_arguments", flagParseHint(err))
	}
	if f.NArg() != 0 {
		return onboardingError(diag, "invalid_arguments", hintErr("env takes no positional arguments"))
	}
	var line, unsetDomain string
	var escape func(string) string
	switch *shell {
	case "sh":
		line, unsetDomain = "export %s='%s'\n", "unset E2B_DOMAIN\n"
		escape = func(s string) string { return strings.ReplaceAll(s, "'", `'"'"'`) }
	case "fish":
		line, unsetDomain, escape = "set -gx -- %s '%s'\n", "set -e E2B_DOMAIN\n", fishEnvEscaper.Replace
	case "powershell":
		line, unsetDomain, escape = "$env:%s = '%s'\n", "Remove-Item Env:E2B_DOMAIN -ErrorAction SilentlyContinue\n", powershellEnvEscaper.Replace
	case "dotenv":
		line, escape = "%s=\"%s\"\n", dotenvEnvEscaper.Replace
	case "json":
	default:
		return onboardingError(diag, "invalid_arguments", hintErr("--shell must be sh, fish, powershell, dotenv, or json"))
	}
	p, err := loadProfile(gf.config, gf.profile)
	if err != nil {
		return onboardingError(diag, "invalid_profile", err)
	}
	key, err := readManagementKey(p.ManagementKeyFile)
	if err != nil {
		return onboardingError(diag, "invalid_credentials_or_trust", err)
	}
	if !utf8.ValidString(key) || strings.IndexByte(p.CAFile, 0) >= 0 {
		return onboardingError(diag, "invalid_credentials_or_trust", hintErr("management API key or CA path cannot be exported as text"))
	}
	if err := readCACertificates(p.CAFile, nil); err != nil {
		return onboardingError(diag, "invalid_credentials_or_trust", err)
	}
	api := strings.TrimRight(p.ManagementOrigin, "/")
	data := strings.TrimRight(cmp.Or(p.DataOrigin, p.ManagementOrigin), "/")
	variables := [...]struct{ name, value string }{
		{"E2B_API_URL", api},
		{"E2B_SANDBOX_URL", data},
		{"E2B_API_KEY", key},
		{"E2B_DOMAIN", p.SandboxDomain},
		{"CELLGLEN_API_URL", api},
		{"CELLGLEN_API_KEY", key},
		{"CELLGLEN_CA_FILE", p.CAFile},
		{"SSL_CERT_FILE", p.CAFile},
		{"REQUESTS_CA_BUNDLE", p.CAFile},
		{"NODE_EXTRA_CA_CERTS", p.CAFile},
	}
	if *shell == "json" {
		env := make(map[string]string, len(variables))
		for _, v := range variables {
			if v.value != "" {
				env[v.name] = v.value
			}
		}
		if json.NewEncoder(out).Encode(env) != nil {
			return 1
		}
		return 0
	}
	if p.SandboxDomain == "" && unsetDomain != "" {
		if _, err := io.WriteString(out, unsetDomain); err != nil {
			return 1
		}
	}
	for _, v := range variables {
		if v.value != "" {
			if _, err := fmt.Fprintf(out, line, v.name, escape(v.value)); err != nil {
				return 1
			}
		}
	}
	return 0
}

func runCA(args []string, gf globalFlags, out, diag io.Writer) int {
	if len(args) != 1 || (args[0] != "path" && args[0] != "print") {
		return onboardingError(diag, "invalid_arguments", hintErr("usage: cellglen ca path|print [--profile NAME]"))
	}
	p, err := loadProfile(gf.config, gf.profile)
	if err != nil {
		return onboardingError(diag, "invalid_profile", err)
	}
	if args[0] == "path" {
		if _, err := fmt.Fprintln(out, p.CAFile); err != nil {
			return 1
		}
		return 0
	}
	var certs bytes.Buffer
	if err := readCACertificates(p.CAFile, &certs); err != nil {
		return onboardingError(diag, "invalid_credentials_or_trust", err)
	}
	if _, err := certs.WriteTo(out); err != nil {
		return 1
	}
	return 0
}

// A misconfigured CA bundle may contain other PEM blocks. Return only parsed
// certificates. With no output buffer, verify that at least one is present.
func readCACertificates(path string, certs *bytes.Buffer) error {
	data, err := trustRead(path)
	if err != nil {
		return err
	}
	for len(data) != 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			continue
		}
		if certs == nil {
			return nil
		}
		if err := pem.Encode(certs, block); err != nil {
			return err
		}
	}
	if certs == nil || certs.Len() == 0 {
		return hintErr("CA file contains no valid PEM certificate: " + safePathForDiag(path))
	}
	return nil
}
