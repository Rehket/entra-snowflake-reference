#!/usr/bin/env python3
"""Summarise a DCM plan_result.json (or deploy_result.json) as Markdown.

    python scripts/plan_summary.py out/plan_result.json >> "$GITHUB_STEP_SUMMARY"

Drops and revokes are listed first: they are the changes a reviewer must not miss.
Standard library only.
"""

import json
import sys

SIGN = {"added": "+", "removed": "-", "changed": "~"}


def grant_lines(changes):
    """Yield (sign, text) for each grant in a role's `grants` collection."""
    for grant in changes:
        target = grant["item_id"]["desc"]
        privileges = [
            c
            for coll in grant.get("changes", [])
            if coll.get("collection_name") == "privileges"
            for c in coll.get("changes", [])
        ]
        if not privileges:  # a role or database role granted to this role
            domain, _, name = target.partition(" ")
            yield SIGN.get(grant["kind"], "?"), f"{domain.lower().replace('_', ' ')} {name}"
        for p in privileges:
            yield SIGN.get(p["kind"], "?"), f"{p['item_id']['desc']} {target}"


def describe(entry):
    """Return (header, [(sign, text)]) for one changeset entry."""
    oid = entry["object_id"]
    header = f"{entry['type']} {oid['domain'].lower().replace('_', ' ')} {oid['fqn'].replace(chr(34), '')}"
    lines = []
    for change in entry.get("changes", []):
        if change.get("kind") == "collection" and change.get("collection_name") == "grants":
            lines.extend(grant_lines(change.get("changes", [])))
        elif change.get("kind") == "set" and (
            entry["type"] != "CREATE" or change["attribute_name"] == "comment"
        ):
            if change["attribute_name"] != "project":
                lines.append(("~", f"{change['attribute_name']} = {change.get('value')!r}"))
        elif change.get("kind") == "changed":
            # An existing object's attribute differs, e.g. drift made by hand.
            lines.append(("~", f"{change.get('attribute_name')}: "
                               f"{change.get('prev_value')!r} -> {change.get('value')!r}"))
        elif change.get("kind") not in ("set", "collection"):
            # Never hide a change this script doesn't understand; show it raw.
            lines.append(("?", json.dumps(change, sort_keys=True)[:300]))
    return header, lines


def main(path):
    with open(path) as f:
        result = json.load(f)
    changeset = result.get("changeset", [])
    print(f"### DCM {result.get('phase', '').lower()}: {result.get('status')}\n")
    if not changeset:
        print("No changes.")
        return
    described = [describe(e) for e in changeset]
    drops = [h for (h, _), e in zip(described, changeset) if e["type"] == "DROP"]
    revokes = [(h, t) for h, lines in described for s, t in lines if s == "-"]
    if drops or revokes:
        print(f"**{len(drops)} drop(s) and {len(revokes)} revoke(s). Check each one.**\n")
        for h in drops:
            print(f"- {h}")
        for h, t in revokes:
            print(f"- {h}: revoke {t}")
        print()
    print("```diff")
    for header, lines in described:
        print(("- " if header.startswith("DROP") else "  ") + header)
        for sign, text in lines:
            print(f"{sign}     {text}")
    print("```")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "out/plan_result.json")
