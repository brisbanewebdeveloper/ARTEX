#!/usr/bin/env bash
# Recovery commands: ./merge.sh --status | --diagnose-dependency | --continue | --resolve | --restart | --abort
# ./merge.sh [--check-scanners | --check-codex | --push | --dry-run | --audit-only] [--max-iterations N]
# Plain runs recover valid checkpoints first. Only fresh runs sync fork main.
# --push controls only publication of custom. Requires authenticated gh and Codex.
# Text conflicts and by default up to five defensive fixes are attempted automatically.
# Codex investigates redacted findings. Only locally proven fixtures can clear this run.
# Validation distinguishes inherited CRLF endings from newly introduced whitespace errors.
# Any ambiguity, failed validation or missing approval stops the custom merge.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")"
die(){
  # Only a source line can cross the worker boundary, never the diagnostic.
  event stop "${BASH_LINENO[0]}"
  printf 'merge.sh: %s\n' "$*" >&2
  exit 1
}

require_clean_custom(){
  local status tracked
  [[ $(git symbolic-ref -q HEAD) == refs/heads/custom ]] || die "Switch to custom first."
  status=$(git status --porcelain --untracked-files=normal)
  if [[ -n $status ]]; then
    event failure checkout-dirty
    # For untracked-only stops, give the operator the pinned tree comparison.
    # Never copy, stash, ignore or open the untracked files.
    if [[ ${1:-} == auto ]] && tracked=$(git status --porcelain --untracked-files=no) && [[ -z $tracked ]]; then
      python3 -I scripts/merge_guard.py paused-preview || echo "Checkpoint preview unavailable." >&2
    fi
    die "Save staged, unstaged and untracked changes first. No files were moved."
  fi
  local marker
  for marker in MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD rebase-merge rebase-apply sequencer; do
    [[ ! -e $(git rev-parse --git-path "$marker") ]] || die "Finish the pending Git operation first."
  done
}

require_pinned_main(){
  if [[ $(python3 -I "$guard" read-pin main) != "$1" ||
        $(python3 -I "$guard" read-pin fork) != "$1" ]]; then
    event failure main-moved
    die "$2"
  fi
}

# shellcheck source=scripts/merge_review.sh
source ./scripts/merge_review.sh

main(){
  local push=no root base url tip candidate name email guard parents
  local mode=merge limit=5 scratch=$MERGE_SCRATCH
  local resume=no saved_base restored='' saved host_review=''
  root=$(git rev-parse --show-toplevel)
  if [[ ${1:-} == --inspect-host ]]; then
    [[ $# == 1 ]] || die "Use --inspect-host alone."
    event mode inspect-host
    name=inspection email=inspection@localhost
    isolate_candidate_git
    (cd "$scratch" && python3 -I "$root/scripts/merge_guard.py" inspect-host)
    return
  fi
  # Only an unqualified invocation can select recovery automatically.
  if [[ $# == 0 && ( -e $MERGE_CHECKPOINT || -L $MERGE_CHECKPOINT ) ]]; then
    resume=auto
  fi
  if [[ ${1:-} == --abort ]]; then
    [[ $# == 1 ]] || die "--abort must be used alone."
    checkpoint abort
    event checkpoint discarded
    echo "Private merge checkpoint discarded. Branches unchanged."
    return 0
  fi
  if [[ ${1:-} == --continue || ${1:-} == --resolve || ${1:-} == --restart ]]; then
    if [[ $1 == --continue && ${2:-} == --review-host && $# == 3 ]]; then
      [[ $3 =~ ^[a-f0-9]{64}$ && -t 0 && -t 2 ]] || die "Host review requires an interactive terminal and an exact review ID."
      printf 'Confirm independent inspection of every protected change for %s. Type REVIEWED to continue: ' "$3" >&2
      local confirmation
      read -r confirmation && [[ $confirmation == REVIEWED ]] || die "Host review cancelled."
      host_review=$3
      set -- --continue
    fi
    [[ $# == 1 ]] || die "Resume must be used alone."
    resume=$1
    shift
  fi
  if [[ ${1:-} == --check-scanners ]]; then
    [[ $# == 1 ]] || die "--check-scanners must be used alone."
    event mode check-scanners
    guard=$PWD/scripts/merge_guard.py
    (cd "$scratch" && python3 -I "$guard" check-scanners)
    return
  fi
  if [[ ${1:-} == --check-codex ]]; then
    [[ $# == 1 ]] || die "--check-codex must be used alone."
    event mode check-codex
    guard=$PWD/scripts/merge_guard.py
    check_codex
    printf 'Codex preflight passed. No merge or scanner checks performed.\n'
    return 0
  fi
  while (( $# )); do
    case "$1" in
      --push) push=yes ;;
      --audit-only|--dry-run)
        [[ $mode == merge ]] || die "Select only one preview mode."
        if [[ $1 == --audit-only ]]; then mode=audit; else mode=dry; fi ;;
      --max-iterations)
        shift
        [[ ${1:-} =~ ^([1-9]|1[0-9]|20)$ ]] || die "Expected 1–20 iterations."
        limit=$1 ;;
      *) die "Usage: ./merge.sh [--check-scanners | --check-codex | --push | --audit-only | --dry-run | --status | --continue | --resolve | --restart | --abort] [--max-iterations N]" ;;
    esac
    shift
  done
  [[ $push == no || $mode == merge ]] || die "Cannot push a preview."
  event mode "$mode"
  event stage checkout
  require_clean_custom "$resume"
  guard=$root/scripts/merge_guard.py
  base=$(python3 -I "$guard" read-pin base)
  event base "$base"
  if [[ $resume != no ]]; then
    event stage recovery
    if [[ $resume == --restart ]]; then
      saved=$(checkpoint pins)
    else
      saved=$(checkpoint load)
    fi
    read -r saved_base tip restored <<< "$saved"
    [[ -z $host_review || $restored =~ ^[0-9a-f]{40}$ ]] || die "Host review needs a saved candidate."
    [[ $resume != --resolve || $restored == conflicts ]] || die "No pending conflicts. Use --continue."
    require_pinned_main "$tip" "Checkpoint branches changed."
    if [[ $resume == auto ]]; then
      if [[ $base == "$saved_base" ]]; then
        resume=--continue
        event checkpoint auto-continue
        echo "Resuming the pinned review without a new fork sync."
      elif [[ $restored == incoming || $restored == conflicts ]]; then
        resume=auto-restart
      else
        event failure saved-work
        die "Checkpoint branches changed. Saved work retained. Inspect ./merge.sh --status before an explicit restart."
      fi
    fi
    if [[ $resume == --restart || $resume == auto-restart ]]; then
      [[ $base != "$saved_base" ]] && git --no-replace-objects merge-base --is-ancestor "$saved_base" "$base" ||
        die "Restart requires a new descendant of the pinned custom commit."
      if git --no-replace-objects merge-base --is-ancestor "$tip" "$base"; then
        die "Incoming commit already integrated."
      elif [[ $? != 1 ]]; then
        die "Could not verify incoming ancestry."
      fi
      if [[ $restored == conflicts ]]; then
        saved=$(python3 -I "$root/scripts/merge_checkpoint.py" restart "$base" "$resume")
        if [[ $saved == "$saved_base $tip carry" ]]; then
          if [[ $resume == --restart ]]; then checkpoint load >/dev/null; fi
          echo "$saved_base" > "$scratch/worker-parent"
        fi
      fi
      if [[ $resume == auto-restart ]]; then
        event checkpoint auto-restart
        echo "Rechecking pinned main against the new custom base without a new fork sync."
      fi
      if [[ -f $scratch/worker-parent ]]; then restored=conflicts; else restored=''; fi
      event checkpoint restarting
    elif [[ $base != "$saved_base" ]]; then
      die "Checkpoint branches changed. Review --status before using --restart or --abort."
    fi
    event checkpoint resuming
  elif [[ $mode == merge && ( -e $MERGE_CHECKPOINT || -L $MERGE_CHECKPOINT ) ]]; then
    die "A merge is paused. Run ./merge.sh alone for recovery or inspect ./merge.sh --status."
  fi
  event preflight scanner-cache
  event stage preflight
  (cd "$scratch" && python3 -I "$guard" preflight)
  check_codex
  touch "$scratch/seen" "$scratch/issues"
  (
    name=preview email=preview@localhost
    isolate_candidate_git
    git clone --template= --quiet --no-local --single-branch --branch custom "$root" "$scratch/candidate"
  )
  [[ $(git -C "$scratch/candidate" rev-parse HEAD) == "$base" ]] || die "custom changed during cloning."
  if [[ $resume == no ]]; then tip=$base; fi
  if [[ $mode != audit ]]; then
    name=$(git config user.name)
    email=$(git config user.email)
  fi
  if [[ $mode == dry ]]; then
    event stage preview
    # Fetch both histories inside the disposable repository only.
    local upstream fork
    upstream=$(git remote get-url upstream 2>/dev/null || echo https://github.com/BaaRai/ARTEX.git)
    git -C "$scratch/candidate" fetch -q --no-tags "$(git remote get-url origin)" refs/heads/main
    fork=$(git -C "$scratch/candidate" rev-parse FETCH_HEAD)
    git -C "$scratch/candidate" fetch -q --no-tags "$upstream" refs/heads/main
    tip=$(git -C "$scratch/candidate" rev-parse FETCH_HEAD)
    if git -C "$scratch/candidate" merge-base --is-ancestor "$tip" "$fork"; then
      tip=$fork
    else
      git -C "$scratch/candidate" merge-base --is-ancestor "$fork" "$tip" ||
        die "Divergent fork history. Cannot safely predict GitHub's merge."
    fi
  elif [[ $mode == merge ]]; then
    # Only sync the intended GitHub fork, even when run from another clone.
    url=$(git config --get remote.origin.url)
    case "${url%.git}" in
      https://github.com/brisbanewebdeveloper/ARTEX|git@github.com:brisbanewebdeveloper/ARTEX|ssh://git@github.com/brisbanewebdeveloper/ARTEX) ;;
      *) die "Expected origin to be brisbanewebdeveloper/ARTEX on GitHub." ;;
    esac
    command -v gh >/dev/null || die "GitHub CLI is required to sync the fork."
    event preflight github-auth
    gh auth status --active --hostname github.com >/dev/null 2>&1 ||
      { event failure github-auth; die "GitHub authentication failed."; }
    # Validate real scanner invocation and the trusted policy before fork sync.
    local open_findings
    local eligibility=''
    if [[ $resume == no && -z $host_review && ! -e $MERGE_CHECKPOINT && ! -L $MERGE_CHECKPOINT ]]; then
      eligibility=locks
    fi
    open_findings=$(cd "$scratch" && python3 -I "$guard" scan "$base" preflight "$base" '' "$eligibility")
    if [[ $open_findings == DEPENDENCY ]]; then
      [[ $eligibility == locks ]] || die "Unexpected dependency correction."
      review_custom_locks
      base=$(python3 -I "$guard" read-pin base)
      tip=$base
      event base "$base"
      open_findings=$(cd "$scratch" && python3 -I "$guard" scan "$base" preflight)
    fi
    [[ $open_findings == 0 ]] || die "Open security findings on custom. Fork sync blocked."
    event preflight sync-ready
    git fetch --no-tags --no-recurse-submodules origin refs/heads/custom:refs/remotes/origin/custom
    git merge-base --is-ancestor refs/remotes/origin/custom "$base" ||
      die "Local custom is behind or diverged from origin/custom. Reconcile it first."

    if [[ $resume == no ]]; then
      event stage sync
      local dispatch upstream_oid remote_oid
      dispatch=$(python3 -I "$guard" sync-receipt claim "$base")
      event write fork-sync
      # GitHub's Sync fork / Update branch operation. No force or local main push.
      echo "Syncing GitHub fork main before reviewing the custom merge."
      case "$dispatch" in
        claimed)
          gh api --hostname github.com --method POST repos/brisbanewebdeveloper/ARTEX/merge-upstream -f branch=main ||
            die "GitHub fork sync failed. Reconcile fork and upstream main before proceeding." ;;
        pending)
          upstream_oid=$(gh api --hostname github.com --method GET repos/BaaRai/ARTEX/git/ref/heads/main --jq .object.sha)
          remote_oid=$(git ls-remote --exit-code --refs origin refs/heads/main)
          [[ $upstream_oid =~ ^[0-9a-f]{40}$ && $remote_oid == "$upstream_oid"$'\trefs/heads/main' ]] ||
            die "Prior fork sync uncertain. Verify upstream and fork main independently. No POST repeated."
          event reconciliation fork-observed ;;
        *) die "Unverified sync state." ;;
      esac

      # Fast-forward local main without switching away from custom. An explicit
      # branch refspec without '+' protects local commits from being discarded.
      event write main-fetch
      git fetch --atomic --no-tags --no-recurse-submodules origin \
        refs/heads/main:refs/remotes/origin/main refs/heads/main:refs/heads/main ||
        die "Fork sync completed but local main could not fast-forward. Check worktrees and history."
      tip=$(python3 -I "$guard" read-pin main)
      require_pinned_main "$tip" "Main changed after sync."
      [[ $dispatch == claimed || $tip == "$upstream_oid" ]] || die "Fork moved during verification."
      python3 -I "$guard" sync-receipt verified "$base"
      event verified main-fetch
    fi
    git -C "$scratch/candidate" fetch --quiet --no-tags origin "$tip"
  fi
  event incoming "$tip"
  parents=$base
  if git -C "$scratch/candidate" merge-base --is-ancestor "$tip" "$base"; then
    echo "Nothing to merge. Checking the existing custom tree."
  else
    parents="$base $tip"
    event stage incoming
    if [[ -z $restored ]]; then save_progress incoming; fi
    # The supervisor allocates fresh private scratch for every run, including resumes.
    (cd "$scratch" && python3 -I "$guard" incoming-sources "$tip" "$base") > "$scratch/fixture-receipt"
  fi
  if [[ -n $restored && $restored != conflicts && $restored != incoming ]]; then
    (
      cd "$scratch/candidate"
      event stage restore
      restore_candidate "$restored"
    )
  elif [[ $parents != "$base" ]]; then
    (
      cd "$scratch/candidate"
      isolate_candidate_git
      event stage merge
      if ! git -c rerere.enabled=false merge --no-ff --no-commit "$tip"; then
        event stage conflicts
        event conflict "$tip"
        (cd "$scratch" && python3 -I "$guard" conflicts "$base")
        if [[ $restored != conflicts ]]; then save_progress conflicts; fi
        resolve_conflicts "$restored"
      elif [[ -f $scratch/worker-parent ]]; then
        die "Saved runner conflicts disappeared. Inspect the private checkpoint."
      fi
      event stage validation
      git diff --quiet || die "Unstaged candidate changes."
      (cd "$scratch" && python3 -I "$guard" secrets)
      (cd "$scratch" && python3 -I "$guard" prepare-candidate "$base" "$tip")
      check_candidate
      (cd "$scratch" && python3 -I "$guard" secrets)
      git -c user.name="$name" -c user.email="$email" commit -qm "Merge reviewed main $tip into custom"
      save_progress "$(git rev-parse HEAD)"
    )
  fi
  review
  if [[ $mode != merge || $candidate == "$base" ]]; then
    echo "Checks passed for $candidate. No custom changes applied."
    return 0
  fi
  [[ $(git -C "$scratch/candidate" show -s --format=%P "$candidate") == "$parents" ]] ||
    die "Unexpected commit parents."

  # Import only the reviewed commit. A failed review leaves custom unchanged.
  event stage integration
  require_clean_custom
  [[ $(git rev-parse HEAD) == "$base" ]] || die "custom changed during review."
  require_pinned_main "$tip" "Main changed during review."
  git fetch --quiet --no-tags --no-recurse-submodules "$scratch/candidate" "$candidate"
  require_clean_custom
  [[ $(git rev-parse HEAD) == "$base" ]] || die "custom changed during import."
  require_pinned_main "$tip" "Main changed during import."
  event write "$candidate"
  git merge --ff-only --no-overwrite-ignore "$candidate"
  [[ $(git rev-parse HEAD) == "$candidate" ]] || die "Reviewed commit was not applied."
  event applied "$candidate"
  checkpoint abort
  event checkpoint retired
  if [[ $push == yes ]]; then
    event stage push
    event write publish
    git -c push.followTags=false push origin "$candidate:refs/heads/custom"
    event pushed "$candidate"
  fi
  printf 'Reviewed merge applied to custom at %s\n' "$candidate"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  exec python3 -I scripts/merge_guard.py run "$@"
fi
