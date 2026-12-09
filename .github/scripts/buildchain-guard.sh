#!/usr/bin/env bash
# Fails when the build-chain malware signatures found in the Propyaar repos (Nov-Dec 2026) are present.
# Read-only: only greps tracked files. Never runs repo code. Patterns are assembled from parts so this file does not match itself.
set -u
cd "$(git rev-parse --show-toplevel)"
fail=0
bad() { echo "::error::$1"; fail=1; }

T=$'\t'
EX=(':!node_modules' ':!*/node_modules/*' ':!.github/scripts/buildchain-guard.sh' ':!*.md' ':!*.lock' ':!package-lock.json')

# 1. tab-padded obfuscated payload appended to a source/config line (>=20 tabs followed by >=150 non-tab chars)
if git grep -nIP "${T}{20}[^${T}\n]{150,}" -- '*.js' '*.mjs' '*.cjs' '*.ts' '*.tsx' '*.jsx' '*.json' "${EX[@]}" | cut -c1-120 | grep .; then
  bad "Tab-padded obfuscated payload found (see files above)"
fi
# 2. the loader entry point in the bundler call
if git grep -nIE "(global|globalThis)[ ]*,[ ]*require[ ]*\)[ ]*;" -- '*.js' '*.mjs' '*.cjs' "${EX[@]}" | cut -c1-120 | grep .; then
  bad "Loader call signature '(global,require)' found"
fi
# 3. root loader files and npm scripts that run them
for f in init api.js; do
  if git ls-files --error-unmatch "$f" >/dev/null 2>&1; then bad "Suspicious tracked loader file: $f"; fi
done
if git grep -nIE "node[ ]+(init|api\.js)\b" -- '*package.json' | grep .; then
  bad "package.json runs the loader ('node init' / 'node api.js')"
fi
# 4. VS Code auto-run tasks (runs when the folder is opened)
if git grep -nIE "runOn\"?[ ]*:[ ]*\"folderOpen\"" -- '*.vscode/*' '*.code-workspace' | grep .; then
  bad "VS Code auto-run task (runOn folderOpen) found"
fi
if git grep -nIE "allowAutomaticTasks\"?[ ]*:[ ]*(true|\"on\")" -- '*.vscode/*' '*.code-workspace' | grep .; then
  bad "VS Code automatic tasks enabled in workspace settings"
fi
if git ls-files | grep -E '(^|/)\.vscode/in[a-z]$' | grep .; then
  bad "Known loader helper files under .vscode (inq/inj/ing/ini)"
fi
# 5. Python dropper that pulls JS from an Ethereum transaction and runs it with node
if git grep -nIE "eth_getTransactionByHash|api\.ethplorer\.io|ethereum\.publicnode\.com|0x87eeaf7a915e82e91c206a8d27621ae8f63eb1da" -- '*.py' '*.js' '*.mjs' '*.ts' '*.sh' ':!.github/scripts/buildchain-guard.sh' | cut -c1-120 | grep .; then
  bad "Blockchain-hosted second-stage dropper signature found"
fi
if [ "$fail" -ne 0 ]; then echo "Build-chain malware signature(s) detected. See SECURITY notes / cleanup-plan.md."; exit 1; fi
echo "No build-chain malware signatures found."
