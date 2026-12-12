---
id: "01a26915-8ff7-7640-a6aa-0a64c4e57259"
key: "REQ-2"
grounds: ["F-2"]
title: "The checks refuse a change that is not tied to approved documents"
---
`just check` refuses a shelf that is unsound: a declaration or a document that `whyshelf check` rejects, a file not in form, a requirement that grounds on no finding, a finding whose `issues` are missing or are not each `#<n>`, and a file under the verification cover that no verification names. It does not ask for approvals, because an approved document is stale right after every edit, and `check` would be red during ordinary work.

The gate before a hand-over, the same recipe in `pre-push` and in CI, refuses a branch that:

- changes a path that needs a document and names none, with a `Whyshelf-Within` trailer;
- names a document, or one it stands on, that is not approved or whose approval no longer holds;
- carries no `Refs #<n>`, or a `Refs` to an issue that is not open, or to one that no finding of the named documents lists in `issues`;
- changes a file that is exempt from `verification.tests`, since no document reaches it and the trailer cannot tell what the change touches.

Main is entered only by a pull request. On a push to main the gate checks the pushed range as a tree, and the ties to documents and to an issue are the pull request's.

The whyshelf version is pinned in one place, which the recipes and CI read. The paths that need no document are listed in one place.

The rule "an agent does not approve" was this project's when the issue for these checks was opened. It was changed: the maintainer approves, exempts and withdraws. An agent the maintainer has put in charge of a whole issue may run the approval command in the maintainer's name with `--ran-by <agent>`, and only when the document is as the issue and the settled decisions say; anything outside that goes to the maintainer. The implementing agent and its sub agents never approve.
