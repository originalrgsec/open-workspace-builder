#!/usr/bin/env bash
# vault-audit: Mechanical integrity checks for the Obsidian knowledge vault.
# Checks wiki links, index-to-disk consistency, frontmatter fields, and stale references.
#
# Usage: bash audit.sh [VAULT_PATH]
#   VAULT_PATH defaults to the first argument or auto-detects from common locations.
#
# Exit code:
#   0 = every check ran and found no issue
#   1 = every check ran and at least one issue was found
#   2 = the audit is incomplete: no vault, no temp folder, or a check could not run
#
# Works with the bash 3.2, BSD grep and BSD awk that macOS ships, and with the
# GNU tools. Do not use `grep -P`: BSD grep lacks it.

set -uo pipefail

# Compare bytes, so a file that is not valid UTF-8 cannot stop awk or tr.
export LC_ALL=C

for tool in awk basename cat dirname find grep mktemp rm sed sort tr; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: '$tool' is not installed; the audit cannot run."
    exit 2
  fi
done

# --- Configuration ---
VAULT_PATH="${1:-}"
if [[ -z "$VAULT_PATH" ]]; then
  for candidate in \
    "/sessions/"*"/mnt/Claude Cowork/Obsidian" \
    "/sessions/"*"/mnt/Claude Cowork/Claude Context/Obsidian" \
    "$HOME/Claude Cowork/Obsidian" \
    "$HOME/Claude Cowork/Claude Context/Obsidian" \
    "$HOME/Documents/Obsidian" \
    "$HOME/Documents/Claude Context/Obsidian"; do
    if [[ -d "$candidate" ]]; then
      VAULT_PATH="$candidate"
      break
    fi
  done
fi

if [[ -z "$VAULT_PATH" || ! -d "$VAULT_PATH" ]]; then
  echo "ERROR: Vault path not found. Pass it as the first argument."
  exit 2
fi
VAULT_PATH="${VAULT_PATH%/}"
# A path that starts with "-" would be read as an option.
[[ "$VAULT_PATH" == -* ]] && VAULT_PATH="./$VAULT_PATH"
NESTED_ROOT="$VAULT_PATH/Claude Context/Obsidian"

# Plain `mktemp` ignores TMPDIR on macOS, so name the folder explicitly.
TEMP_BASE="${TMPDIR:-/tmp}"
if ! WORK=$(mktemp -d "${TEMP_BASE%/}/vault-audit.XXXXXX") || [[ ! -d "$WORK" ]]; then
  echo "ERROR: Cannot create a temporary folder in $TEMP_BASE; nothing was audited."
  exit 2
fi
trap 'rm -rf "$WORK"' EXIT

# Loops below read from files, not pipes. A loop fed by a pipe runs in a
# subshell, where these counters and a failed command would be lost.
ISSUES=0
WARNINGS=0
NOT_RUN=0

issue() {
  ISSUES=$((ISSUES + 1))
  echo "  ISSUE: $1"
}

warn() {
  WARNINGS=$((WARNINGS + 1))
  echo "  WARN:  $1"
}

# Expected conditions: shown, not counted.
info() {
  echo "  INFO:  $1"
}

# Something could not be examined. The audit can no longer pass.
not_run() {
  NOT_RUN=$((NOT_RUN + 1))
  echo "  ERROR: $1"
}

section() {
  echo ""
  echo "=== $1 ==="
}

# list_files OUTPUT FIND-ARGS... writes NUL-separated paths to OUTPUT. -L follows
# symbolic links, as [[ -d ]] does; without it a linked folder is skipped.
list_files() {
  local output="$1"
  shift
  find -L "$@" -print0 > "$output" || not_run "Could not list every file under $1"
}

# matches FILE GREP-ARGS... returns 0 on a match and 1 on none. A file that
# cannot be read is reported and returns 2.
matches() {
  local file="$1"
  shift
  grep -q "$@" "$file" 2>/dev/null
  local status=$?
  if [[ $status -gt 1 ]]; then
    not_run "Could not search ${file#"$VAULT_PATH"/}"
    return 2
  fi
  return $status
}

# has_field FILE PATTERN: is there a matching line in the first 20?
# Returns 0, 1 or 2 like `matches`.
has_field() {
  FIELD="$2" awk '
    NR > 20 { exit }
    $0 ~ ENVIRON["FIELD"] { found = 1; exit }
    END { exit !found }
  ' "$1" 2>/dev/null
  local status=$?
  if [[ $status -gt 1 ]]; then
    not_run "Could not read ${1#"$VAULT_PATH"/}"
    return 2
  fi
  return $status
}

# Prints a file without HTML comments, fenced code blocks and inline code,
# where [[...]] is an example or a shell test and not a link. Writes the kind of
# block still open at the end of the file, if any, to $WORK/unclosed.
prose() {
  : > "$WORK/unclosed" && UNCLOSED="$WORK/unclosed" awk '
    # A fence closes with at least as many of the same character, alone.
    !comment && /^[[:space:]]*(```|~~~)/ {
      line = $0
      gsub(/[[:space:]]/, "", line)
      char = substr(line, 1, 1)
      for (size = 0; substr(line, size + 1, 1) == char; size++) { }
      rest = substr(line, size + 1)
      if (!fence && !(char == "`" && index(rest, "`"))) {
        fence = size; mark = char
        next
      }
      if (fence && char == mark && size >= fence && rest == "") { fence = 0; next }
    }
    fence { next }
    {
      line = $0
      gsub(/`[^`]*`/, "", line)
      out = ""
      while (line != "") {
        if (comment) {
          end = index(line, "-->")
          if (!end) { line = ""; break }
          line = substr(line, end + 3)
          comment = 0
        } else {
          start = index(line, "<!--")
          if (!start) { out = out line; break }
          out = out substr(line, 1, start - 1)
          line = substr(line, start + 4)
          comment = 1
        }
      }
      print out
    }
    END {
      if (fence) print "code block" > ENVIRON["UNCLOSED"]
      if (comment) print "HTML comment" > ENVIRON["UNCLOSED"]
    }
  ' "$1" 2>/dev/null
}

# Lowercase, with every run of other characters replaced by one hyphen.
slugify() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//'
}

# header_exists ANCHOR FILE returns 0, 1 or 2 like `matches`. Obsidian accepts
# `#Module: X`, `#Module X` and `#module-x` for the header `## Module: X`.
# `#Section#Subsection` names a path of headers; the last one is checked.
header_exists() {
  local anchor="${1##*#}" file="$2"
  ANCHOR="$anchor" SLUG="$(slugify "$anchor")" awk '
    /^#+[[:space:]]/ {
      sub(/^#+[[:space:]]+/, ""); sub(/[[:space:]]+$/, "")
      slug = tolower($0)
      gsub(/[^a-z0-9]+/, "-", slug); sub(/^-/, "", slug); sub(/-$/, "", slug)
      if (tolower($0) == tolower(ENVIRON["ANCHOR"]) ||
          (slug != "" && slug == ENVIRON["SLUG"])) { found = 1; exit }
    }
    END { exit !found }
  ' "$file" 2>/dev/null
  local status=$?
  if [[ $status -gt 1 ]]; then
    not_run "Could not read ${file#"$VAULT_PATH"/}"
    return 2
  fi
  return $status
}

# listed NAME[<tab>FOLDER] returns 0, 1 or 2 like `matches`. "Home Ops", "HOME-OPS"
# and "Home Ops (v2)" all match home-ops, but "app" does not match app-archived.
listed() {
  PROJECT="$1" awk '
    function words(text) {
      text = tolower(text)
      gsub(/[^a-z0-9]+/, "-", text); gsub(/^-|-$/, "", text)
      return text
    }
    # Every name on a line: link folder, link text, table cell, bold or list item.
    function known(line,   part, count, i) {
      count = split(line, part, /[][|*\/#(),:;]|\\|\.md| [-] | — | – /)
      for (i = 1; i <= count; i++) if (words(part[i]) != "") names[words(part[i])] = 1
      # Again with "/" and ":" kept, for names such as "AI/ML Tool".
      count = split(line, part, /[][|*#()]|\\| [-] | — | – /)
      for (i = 1; i <= count; i++) if (words(part[i]) != "") names[words(part[i])] = 1
    }
    { known($0) }
    END {
      count = split(ENVIRON["PROJECT"], wanted, "\t")
      for (i = 1; i <= count; i++) {
        bare = wanted[i]; sub(/[[:space:]]*\(.*/, "", bare)
        # A name with no Latin letters or digits cannot be compared.
        if (words(wanted[i]) == "") exit 0
        if (words(wanted[i]) in names || (words(bare) in names)) exit 0
      }
      exit 1
    }
  ' "$WORK/known" 2>/dev/null
  local status=$?
  if [[ $status -gt 1 ]]; then
    not_run "Could not search the project indexes"
    return 2
  fi
  return $status
}

list_files "$WORK/markdown" "$VAULT_PATH" -name "*.md" -not -path "*/.smart-env/*" \
  -not -path "*/_templates/*" -not -path "*/_archived/*"
# A check that examines nothing is a failure, not a clean result.
if [[ ! -s "$WORK/markdown" ]]; then
  echo "ERROR: No markdown files found in $VAULT_PATH; nothing to audit."
  exit 2
fi

# Every path in the vault and, on the same line of a second file, its name.
find -L "$VAULT_PATH" ! -name $'*\n*' > "$WORK/paths" ||
  not_run "Could not list every file under $VAULT_PATH"
sed 's|.*/||' "$WORK/paths" > "$WORK/names" || not_run "Could not list the file names"

# BSD find leaves out a folder that contains itself without an error. The path
# below a link is a loop if the folder is also one of its own parents.
list_files "$WORK/folders" "$VAULT_PATH" -type d -not -path "*/.git/*" \
  -not -path "*/.smart-env/*" -not -path "*/_templates/*" -not -path "*/_archived/*"
link=""
while IFS= read -r -d '' folder; do
  if [[ -L "$folder" && "$folder" != "$VAULT_PATH" ]]; then
    link="$folder"
  elif [[ -z "$link" || "$folder" != "$link"/* ]]; then
    continue
  fi
  parent="$folder"
  while [[ "$parent" != "$VAULT_PATH" ]]; do
    parent="${parent%/*}"
    if [[ "$folder" -ef "$parent" ]]; then
      not_run "Symbolic link loop at ${folder#"$VAULT_PATH"/}"
      break
    fi
  done
done < "$WORK/folders"

# With -L, only a link whose target is missing still has type l.
list_files "$WORK/dead" "$VAULT_PATH" -type l -not -path "*/.git/*" \
  -not -path "*/.smart-env/*" -not -path "*/_templates/*" -not -path "*/_archived/*"
while IFS= read -r -d '' folder; do
  not_run "Symbolic link to nothing: ${folder#"$VAULT_PATH"/}"
done < "$WORK/dead"

# --- Check 1: Wiki Link Resolution ---
section "Wiki Link Resolution"
echo "Scanning all .md files for [[...]] links and verifying targets exist..."

BEFORE=$((ISSUES + NOT_RUN))
while IFS= read -r -d '' mdfile <&3; do
  rel_file="${mdfile#"$VAULT_PATH"/}"
  # [[target]], [[target|display]] or, in a table, [[target\|display]].
  if ! prose "$mdfile" > "$WORK/prose" || ! awk '
    {
      while (match($0, /\[\[[^]|]+/)) {
        target = substr($0, RSTART + 2, RLENGTH - 2)
        sub(/\\$/, "", target)
        print target
        $0 = substr($0, RSTART + RLENGTH)
      }
    }
  ' "$WORK/prose" > "$WORK/links"; then
    not_run "Could not read $rel_file"
    continue
  fi
  if [[ -s "$WORK/unclosed" ]]; then
    warn "Unclosed $(cat "$WORK/unclosed") in $rel_file: links after it were not checked"
  fi

  while read -r raw_target <&4; do
    [[ -z "$raw_target" || "$raw_target" == http* || "$raw_target" == "#"* ]] && continue

    target="${raw_target%%#*}"
    anchor=""
    [[ "$raw_target" == *"#"* ]] && anchor="${raw_target#*#}"

    # From the vault root, then from the note's own folder.
    resolved=""
    file_dir=$(dirname "$mdfile")
    for candidate in "$VAULT_PATH/$target" "$VAULT_PATH/$target.md" \
                     "$file_dir/$target" "$file_dir/$target.md"; do
      if [[ -e "$candidate" ]]; then
        resolved="$candidate"
        break
      fi
    done

    # Obsidian also finds a note by name alone, anywhere in the vault.
    if [[ -z "$resolved" ]]; then
      name=$(basename -- "$target")
      hit=$(grep -n -x -F -e "$name" -e "$name.md" "$WORK/names")
      if [[ $? -gt 1 ]]; then
        not_run "Could not search the file list for [[$raw_target]]"
        continue
      fi
      if [[ -n "$hit" ]]; then
        resolved=$(sed -n "${hit%%:*}p" "$WORK/paths")
      fi
    fi

    if [[ -z "$resolved" ]]; then
      if [[ "$target" == *"/stories/"* || "$target" == stories/* ]]; then
        # Expected: story files are created when the work starts.
        info "Forward-reference story link in $rel_file -> [[$raw_target]]"
      elif [[ "$target" =~ ^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*)+$ ]]; then
        warn "Dotted name in $rel_file -> [[$raw_target]] (probably prose, not a link)"
      else
        issue "Broken link in $rel_file -> [[$raw_target]]"
      fi
      continue
    fi

    # `#^id` points at a block, not a header.
    if [[ -n "$anchor" && "$anchor" != *"^"* && -f "$resolved" && "$resolved" == *.md ]]; then
      header_exists "$anchor" "$resolved"
      if [[ $? -eq 1 ]]; then
        issue "Anchor not found in $rel_file -> [[$raw_target]] (no header matches #$anchor)"
      fi
    fi
  done 4< "$WORK/links"
done 3< "$WORK/markdown"

if [[ $((ISSUES + NOT_RUN)) -eq $BEFORE ]]; then
  echo "  All wiki links resolve."
fi

# --- Check 2: Index-to-Disk Consistency ---
section "Index-to-Disk Consistency"
echo "Verifying every project folder appears in its tier index and vice versa..."

PROJECTS_DIR="$VAULT_PATH/projects"
if [[ ! -d "$PROJECTS_DIR" && -d "$NESTED_ROOT/projects" ]]; then
  PROJECTS_DIR="$NESTED_ROOT/projects"
fi
HAVE_PROJECTS=true
if [[ ! -d "$PROJECTS_DIR" ]]; then
  HAVE_PROJECTS=false
  issue "Missing folder: projects/"
elif [[ ! -r "$PROJECTS_DIR" || ! -x "$PROJECTS_DIR" ]]; then
  HAVE_PROJECTS=false
  not_run "Could not read projects/"
fi

for tier_dir in "$PROJECTS_DIR"/*/; do
  [[ ! -d "$tier_dir" ]] && continue
  tier_dir="${tier_dir%/}"
  tier=$(basename "$tier_dir")
  tier_index="$tier_dir/_index.md"

  if [[ ! -f "$tier_index" ]]; then
    issue "Missing tier index: projects/$tier/_index.md"
    continue
  fi
  if ! prose "$tier_index" > "$WORK/index"; then
    not_run "Could not read projects/$tier/_index.md"
    continue
  fi

  # Every project folder is linked from the tier index. Its name alone is not
  # enough: `app` also appears in `app-archived`.
  for project_dir in "$tier_dir"/*/; do
    [[ ! -d "$project_dir" ]] && continue
    project=$(basename "$project_dir")
    matches "$WORK/index" -F \
      -e "[[projects/$tier/$project/" -e "[[projects/$tier/$project|" \
      -e "[[projects/$tier/$project\\|" -e "[[projects/$tier/$project]]" \
      -e "[[$project/" -e "[[$project|" -e "[[$project\\|" -e "[[$project]]"
    if [[ $? -eq 1 ]]; then
      issue "Project folder '$tier/$project' exists on disk but is not linked in $tier/_index.md"
    fi
  done

  # Every project linked in the tier index has a folder.
  if ! PREFIX="[[projects/$tier/" awk '
    {
      while (start = index($0, ENVIRON["PREFIX"])) {
        $0 = substr($0, start + length(ENVIRON["PREFIX"]))
        name = $0
        sub(/[]|\/#\\].*/, "", name)
        if (name != "" && name != "_index") print name
      }
    }
  ' "$WORK/index" | sort -u > "$WORK/linked"; then
    not_run "Could not read the links in projects/$tier/_index.md"
    continue
  fi
  while IFS= read -r linked; do
    if [[ ! -e "$tier_dir/$linked" && ! -e "$tier_dir/$linked.md" ]]; then
      issue "Project '$tier/$linked' listed in index but folder missing on disk"
    fi
  done < "$WORK/linked"
done

echo "  Index-to-disk check complete."

# --- Check 3: Bootstrap Manifest Consistency ---
section "Bootstrap Manifest Consistency"
echo "Checking that the tiers and projects in _bootstrap.md exist in the project indexes..."

BOOTSTRAP=""
for candidate in "$VAULT_PATH/_bootstrap.md" "$NESTED_ROOT/_bootstrap.md"; do
  if [[ -f "$candidate" ]]; then
    BOOTSTRAP="$candidate"
    break
  fi
done

if [[ -z "$BOOTSTRAP" ]]; then
  issue "_bootstrap.md is missing (checked vault root and Claude Context/Obsidian/)"
elif ! prose "$BOOTSTRAP" > "$WORK/bootstrap" || ! awk '
    # Prints "tier NAME" for each ### heading and "project NAME" for the first
    # cell of each table row below it. Later cells hold prose, often in bold.
    /^## / { manifest = /^## Project Manifest/; tier = 0; next }
    !manifest { next }
    /^### / {
      sub(/^### +/, ""); sub(/[[:space:]]+$/, "")
      if ($0 != "") { print "tier " $0; tier = 1 }
      next
    }
    !/^[[:space:]]*[|]/ { rows = 0; next }
    /^[[:space:]]*[|][[:space:]]*:?-+:?[[:space:]]*([|]|$)/ { rows = 1; next }
    tier && rows {
      gsub(/\\[|]/, "\001")
      sub(/^[[:space:]]*[|]/, ""); sub(/[|].*/, "")
      if (match($0, /[*][*][^*]+[*][*]/)) $0 = substr($0, RSTART + 2, RLENGTH - 4)
      links = 0
      while (match($0, /\[\[[^]]+/)) {
        link = substr($0, RSTART + 2, RLENGTH - 2)
        $0 = substr($0, RSTART + RLENGTH)
        links++
        # projects/<Tier>/<project>/status names <project>, whatever its text.
        path = link; sub(/[#\001].*/, "", path)
        if (split(path, part, "/") > 2 && part[1] == "projects") path = part[3]
        else sub(/\/.*/, "", path)
        sub(/\.md$/, "", path)
        text = link
        if (!sub(/.*\001/, "", text)) text = path
        print "project " text "\t" path
      }
      if (links) next
      gsub(/^[[:space:]]+|[[:space:]]+$/, "")
      if ($0 != "") print "project " $0
    }
  ' "$WORK/bootstrap" > "$WORK/manifest"; then
  not_run "Could not read _bootstrap.md"
elif ! grep -q '^tier ' "$WORK/manifest"; then
  not_run "_bootstrap.md names no tier (### heading) under ## Project Manifest"
else
  # projects/_index.md lists only tiers, so compare with every tier index and
  # folder name.
  : > "$WORK/known"
  for index in "$PROJECTS_DIR"/_index.md "$PROJECTS_DIR"/*/_index.md; do
    [[ ! -f "$index" ]] && continue
    prose "$index" >> "$WORK/known" || not_run "Could not read ${index#"$VAULT_PATH"/}"
  done
  for project_dir in "$PROJECTS_DIR"/*/*/; do
    [[ -d "$project_dir" ]] && basename "$project_dir" >> "$WORK/known"
  done
  while read -r kind name <&3; do
    if [[ "$kind" == tier ]]; then
      # "### Work (client projects)" may name the folder Work.
      bare=$(printf '%s\n' "$name" | sed 's/[[:space:]]*(.*//')
      if [[ ! -f "$PROJECTS_DIR/$name/_index.md" &&
            ( -z "$bare" || ! -f "$PROJECTS_DIR/$bare/_index.md" ) ]]; then
        warn "Tier '$name' in _bootstrap.md but projects/$name/_index.md is missing"
      fi
      continue
    fi
    label="${name%%$'\t'*}"
    listed "$name"
    if [[ $? -eq 1 ]]; then
      warn "Project '$label' in _bootstrap.md but not in any project index"
    fi
  done 3< "$WORK/manifest"
  if ! grep -q '^project ' "$WORK/manifest"; then
    for project_dir in "$PROJECTS_DIR"/*/*/; do
      [[ ! -d "$project_dir" ]] && continue
      warn "_bootstrap.md lists no projects in a table under ## Project Manifest, so none were compared"
      break
    done
  fi
  echo "  Bootstrap consistency check complete."
fi

# --- Check 4: Stale Inbox References ---
section "Stale Research Inbox References"
echo "Scanning project files for references to research/inbox/..."

BEFORE=$((ISSUES + NOT_RUN))
while IFS= read -r -d '' mdfile <&3; do
  rel_file="${mdfile#"$VAULT_PATH"/}"
  # Workflow docs and session logs mention the inbox legitimately.
  [[ "$rel_file" == "research/_index.md" ]] && continue
  [[ "$rel_file" == "research/readme.md" ]] && continue
  [[ "$rel_file" == *"/sessions/"* ]] && continue

  # Only flag wiki-link syntax [[research/inbox/...]], not prose mentions
  if matches "$mdfile" -F -e '[[research/inbox/'; then
    issue "Stale inbox wiki link in $rel_file"
    grep -n -F -m 3 -e '[[research/inbox/' "$mdfile" | sed 's/^/         /'
  fi
done 3< "$WORK/markdown"

if [[ $((ISSUES + NOT_RUN)) -eq $BEFORE ]]; then
  echo "  No stale inbox references found."
fi

# --- Check 5: Frontmatter Field Presence ---
section "Frontmatter Validation"

echo "Checking status.md files for last-updated frontmatter..."
if [[ "$HAVE_PROJECTS" == true ]]; then
  list_files "$WORK/status" "$PROJECTS_DIR" -name "status.md" -not -path "*/_archived/*"
  while IFS= read -r -d '' status_file <&3; do
    has_field "$status_file" '(last-)?updated:'
    [[ $? -eq 1 ]] && issue "Missing last-updated in ${status_file#"$VAULT_PATH"/}"
  done 3< "$WORK/status"
fi

echo "Checking processed research notes for projects: frontmatter..."
if [[ -d "$VAULT_PATH/research/processed" ]]; then
  list_files "$WORK/research" "$VAULT_PATH/research/processed" -name "*.md"
  while IFS= read -r -d '' research_file <&3; do
    has_field "$research_file" '^projects:'
    [[ $? -eq 1 ]] && issue "Missing projects: field in ${research_file#"$VAULT_PATH"/}"
  done 3< "$WORK/research"
fi

echo "  Frontmatter validation complete."

# --- Check 6: Required Structural Files ---
section "Required Structural Files"
echo "Verifying critical vault files exist..."

for required_file in \
  "_bootstrap.md" \
  "_index.md" \
  "projects/_index.md" \
  "decisions/_index.md" \
  "research/_index.md" \
  "code/_index.md" \
  "business/_index.md" \
  "self/_index.md"; do
  if [[ ! -f "$VAULT_PATH/$required_file" && ! -f "$NESTED_ROOT/$required_file" ]]; then
    issue "Missing required file: $required_file"
  fi
done

if [[ "$HAVE_PROJECTS" == true ]]; then
  # Each project has _index.md and status.md. A project whose _index.md says
  # `status: parked` has no active work, so it needs no status.md.
  list_files "$WORK/projects" "$PROJECTS_DIR" -mindepth 2 -maxdepth 2 -type d \
    -not -name "_archived" -not -path "*/_archived/*"
  while IFS= read -r -d '' project_dir <&3; do
    proj_rel="${project_dir#"$VAULT_PATH"/}"
    if [[ ! -f "$project_dir/_index.md" ]]; then
      issue "Missing _index.md in $proj_rel"
      [[ ! -f "$project_dir/status.md" ]] && issue "Missing status.md in $proj_rel"
    elif [[ ! -f "$project_dir/status.md" ]]; then
      has_field "$project_dir/_index.md" '^status:[[:space:]]*parked[[:space:]]*$'
      [[ $? -eq 1 ]] && issue "Missing status.md in $proj_rel"
    fi
  done 3< "$WORK/projects"

  echo "Checking for index.md naming drift (should be _index.md)..."
  list_files "$WORK/drift" "$PROJECTS_DIR" -mindepth 2 -maxdepth 3 -name "index.md"
  while IFS= read -r -d '' drift_file <&3; do
    warn "Naming convention: '${drift_file#"$VAULT_PATH"/}' should be renamed to '_index.md' (underscore prefix required)"
  done 3< "$WORK/drift"
fi

echo "  Structural file check complete."

# --- Summary ---
section "Summary"
echo "  Issues:   $ISSUES"
echo "  Warnings: $WARNINGS"
echo ""

if [[ $NOT_RUN -gt 0 ]]; then
  echo "RESULT: INCOMPLETE — $NOT_RUN item(s) could not be checked, $ISSUES issue(s) found in the rest."
  exit 2
elif [[ $ISSUES -gt 0 ]]; then
  echo "RESULT: FAIL — $ISSUES issue(s) found."
  exit 1
elif [[ $WARNINGS -gt 0 ]]; then
  echo "RESULT: PASS with $WARNINGS warning(s)."
else
  echo "RESULT: PASS — vault is clean."
fi
exit 0
