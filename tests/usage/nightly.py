"""Report current gaps against the reviewed labels, not the regression baseline."""

import json
from score import measure


patterns = {
    "go/dot": "dot import",
    "npm/express-jwt": "CommonJS `var` binding",
    "python/conditional": "conditional import",
    "rust/scoped": "function-local `use`",
    "rust/whoami": "call in a macro argument",
}


def report(corpus, result):
    if result["incomplete"]:
        raise ValueError(f"Incomplete usage benchmark: {sorted(result['incomplete'])}")
    gaps = []
    for language, suite in corpus.items():
        for name, case in suite["cases"].items():
            key = f"{language}/{name}"
            level = result["evidence"][key][0]
            listed = case.get("listed")
            if listed:
                expected, label = "affected_call", "Listed: " + ", ".join(listed)
            elif case.get("calls"):
                expected, label = "package_call", "Package call"
            else:
                expected, label = None, "No direct call"
            observed = level if level in ("package_call", "affected_call") else None
            misplaced = key in result["location_errors"]
            if expected == observed and not misplaced:
                continue
            pattern = patterns.get(f"{language}/{name.split('/')[0]}", "")
            error = " (invalid location or symbol)" if misplaced else ""
            gaps.append(f"| `{key}` | {pattern} | {label} | `{level}`{error} |")

    count = len(gaps)
    body = [f"**Cases with gaps: {count} of {len(result['evidence'])}**",
            "", "Each case counts once. Unknowns on negative controls are not gaps. "
            "These static checks do not establish exploitability."]
    if gaps:
        body.extend(["", "| Case | Pattern | Expected | Reported |", "| --- | --- | --- | --- |", *gaps])
    return {"count": count, "body": "\n".join(body)}


if __name__ == "__main__":
    print(json.dumps(report(*measure(None))))
