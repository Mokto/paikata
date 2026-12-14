from nightly import report


cases = {"listed": {"listed": {"read": [2]}}, "other": {"calls": [3]}, "control": {}}
corpus = {"go": {"cases": cases}}
evidence = {"go/listed": ["affected_call", 2, "read"], "go/other": ["package_call", 3], "go/control": ["unknown"]}
result = dict(evidence=evidence, incomplete={}, location_errors=[])
assert report(corpus, result)["count"] == 0

evidence["go/listed"] = ["package_call", 2]
evidence["go/other"] = ["unknown"]
evidence["go/control"] = ["package_call", 4]
result["location_errors"] = ["go/control"]
gaps = report(corpus, result)
assert gaps["count"] == 3 and "Listed: read" in gaps["body"] and "invalid location" in gaps["body"]

result["incomplete"] = {"go": {"cases": ["listed"]}}
try:
    report(corpus, result)
except ValueError:
    pass
else:
    raise AssertionError("Incomplete coverage must not update the tracking issue")
