# ADR-0023: The NOVA repository: git-compatible, append-only version control on the store

**Status:** accepted and built.

## Context
The owner asked that Claude, working inside NOVA (ADR-0022), be able to push its work to a local repository, "very much like git". Two needs meet here:
- Claude's changes must be kept, compared and reviewed.
- An agent must never be able to destroy or rewrite what is already recorded.

## Decision
NOVA has a built-in repository service (`kernel/src/repo.rs`) that stores **git objects in git's own SHA-256 object format** on the NOVA store.

- **Objects** are git's own. `blob`, `tree` (modes `100644` and `40000`, in git's sort order) and `commit` (`tree`, `parent`, `author`, `committer`, message) are each stored as `"<type> <len>\0<content>"` and named by the SHA-256 of those bytes. An exported repository is therefore a real git repository: the acceptance test rebuilds one, and `git fsck --strict`, `git log` and `git show` agree with NOVA.
- **Storage.** The store namespace is `repo:<name>`. `o/<hex>` holds an object and `r/<branch>` a branch head. Objects are content-addressed, so a file that is the same in every commit is stored once.
- **Append-only.** A commit always builds on its branch's current head, and NOTHING deletes objects or moves a branch backwards: there is no force-push, no reset and no branch deletion. An unchanged push makes no commit. Rewriting history is not refused by a rule; there is simply no operation that does it.
- **Who may push where** is in the signed manifest: `repo = "nova claude/"` lets a cell push to repository `nova`, only to branches starting with `claude/`. A push records a folder of the app's **own** home folder (ADR-0021's `/home`); paths with `..`, `.` or `.git` are refused. The author is the cell's name, and the time is NOVA's clock.
- **Disk contents are hostile.** Every object read is hashed again and must match its name, and headers, trees and commits are parsed with bounds. A tampered object is reported as corrupt and never served. `opt/nova/repoverify=off` turns that check off as the negative control.
- **The Linux interface.** Apps use files, so any program, in any language, can push:
  - `/repo/push`: write a request (`branch <name>` / `from <folder>` / blank line / message), then read the answer from the same file (`ok <commit>` or `refused: <why>`);
  - `/repo/log/<branch>`: the history, newest first;
  - `/repo/show/<branch-or-commit>:<path>`: a file as committed.
- **The owner's interface.** Agent commands `repo-log`, `repo-files`, `repo-show` and `repo-diff`. `repo-export` (DEBUG) hands every object and branch out so the history can be rebuilt with real git, outside NOVA.

## Dependency: sha2
SHA-256 comes from RustCrypto's `sha2` 0.10.8 (MIT/Apache-2.0). It is vendored in `vendor/crates` with `digest`, `block-buffer`, `crypto-common`, `generic-array`, `typenum`, `cfg-if`, `cpufeatures` and `version_check`. It is built with **`force-soft`**: portable code only, never SIMD or SHA-NI, because the kernel keeps no SSE state. It is the kernel's second dependency after `ed25519-compact`. The rule "no crypto primitives of our own" (ADR-0006) is why SHA-256 was not hand-written. A boot self-test checks git's own ids for the blob `"hello\n"` and the empty tree.

## Why not run real git?
In time NOVA will run git itself through the Linux personality (Claude Code expects it). Git needs processes (`fork`/`exec`), hard links, permissions and timestamps, which NOVA's Linux layer doesn't offer yet. The repository service gives the same object model now and enforces append-only history in the OS, where an agent can't turn it off with `git push --force`. When git runs inside NOVA, its pushes will land in this same store, through a NOVA remote that keeps the same rules.

## Consequences
- Claude, or any app with a `repo` grant, can record its work as reviewable, permanent history.
- The owner can export it at any time as an ordinary git repository.
- Big files are limited to 4 MiB each (the store's largest value). History grows forever by design; pruning would need the owner and doesn't exist yet.
