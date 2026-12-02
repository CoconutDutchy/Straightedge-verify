<!-- Copyright 2026 Fronson Dinkelaar, trading as Order of Operation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Timestamp: 2026-12-02 23:49 NZDT (UTC+13:00) -->

# Straightedge-verify: rules for working in this repo

This repo is **public** and licensed under Apache-2.0. It holds only two things: the Straightedge
audit log format (`LOG_FORMAT.md`) and a checker for it (`straightedge_verify.py`). The owner is
Fronson Dinkelaar. The runtime that writes the logs lives in a separate private repo and is not
part of this one.

## What may go here, and what may not

- **Only the log format, the checker, its tests and its docs.** Nothing else from the private
  Straightedge repo: no runtime code, review pages, demos, design notes or internal names.
- **No research or method notes.** Don't explain where the ideas behind Straightedge come from,
  and don't name or describe any unpublished work. If a change seems to need that, stop and ask
  the owner.
- **Everything here is public as soon as it is pushed**, branches and pull requests included.
  Read every file and commit message with that in mind before pushing.
- **Never commit keys, passwords or tokens.** Test logs and fixtures must be invented and say so.
  Never use real people, businesses or customer data.

## Every new file

Start every new source file with this header, in the comment style the file needs, plus a
timestamp in NZ time taken from the clock (never later than the real time):

```
# Copyright 2026 Fronson Dinkelaar, trading as Order of Operation
# SPDX-License-Identifier: Apache-2.0
# Timestamp: 2026-12-02 23:49 NZDT (UTC+13:00)
```

## The log format is a contract

- `LOG_FORMAT.md` is what other people build checkers from. Never change how hashes are computed
  or what a valid log is without the owner agreeing first.
- New event types are fine; the checker must keep accepting any event type it doesn't know.
- When the format and the checker disagree, the format is right; fix the checker and add a test.

## Technical rules

- Single file, Python 3.8+, standard library only (see `README.md`). Ask before adding any
  third-party dependency.
- Run `python -m pytest -q` before saying anything is done, and give the count.
- For a new test, show it fails without the change and passes with it.
- Errors say what is wrong with the log and where (which event, which field).

## Words users see

Plain words. Say what happened and what to do next. Don't use a word with several meanings
without making clear which one is meant.

## How to work

- Never push to `main`. Work on a branch and open a pull request for the owner to merge.
- End each task by saying plainly whether it is completed, partly done (with the gaps), or
  waiting on the owner (with the question).

## The owner's computer

Windows and PowerShell. Give commands as `python ...` (or `py ...` if `python` isn't found), one
per line, with plain step-by-step instructions.
