"""DNS over TLS query padding over a recorded query stream.

Every query carries its identifier, its question name, its record type, its
wire length and its client tag.  The walk is parse, classify, pad, policy and
emit: parsing closes the record shape and canonicalises the name,
classification decides whether a question is bulk and how deep it sits,
padding picks the target block, policy applies the per query cap and the
stream budget, and emit publishes the padded totals.  A refusal stops at its
own stage, keeps the stages already walked and hands the caller's counters
back untouched.
"""

from __future__ import annotations

import re

ERROR = "invalid query stream"
STAGES = ("parse", "classify", "pad", "policy", "emit")
QUERY_FIELDS = ("id", "name", "rtype", "len", "client")
TYPES = ("A", "AAAA", "HTTPS", "TXT", "NS")
SMALL_TYPES = ("A", "AAAA")
BLOCKS = (64, 128, 468, 512, 1024)
BULK_FLOOR = 468
MAX_QUERIES = 12
MAX_NAME = 253
MAX_WIRE = 4096
MAX_TEXT = 4096
DIGITS = re.compile(r"[0-9]+")
CLIENT = re.compile(r"[a-z][a-z0-9]{1,7}")
LABEL = re.compile(r"(?![0-9-])[A-Za-z0-9-]{1,63}(?<!-)")
TLD = re.compile(r"[A-Za-z]{2,63}")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _int(value, low, high):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def _summary(value):
    return dict(value) if isinstance(value, dict) else {}


def canonical_name(raw):
    """Lowercase the question name and drop at most one trailing dot."""
    text = _text(raw, MAX_NAME + 1)
    if text.endswith("."):
        text = text[:-1]
    if not 1 <= len(text) <= MAX_NAME:
        raise ValueError(ERROR)
    labels = text.split(".")
    if len(labels) < 2:
        raise ValueError(ERROR)
    for label in labels[:-1]:
        if not LABEL.fullmatch(label):
            raise ValueError(ERROR)
    if not TLD.fullmatch(labels[-1]):
        raise ValueError(ERROR)
    return ".".join(label.lower() for label in labels)


def parse_stream(text):
    """Decode the query stream, keeping its recorded order."""
    body = _text(text, MAX_TEXT)
    queries = []
    for chunk in body.split("|"):
        fields = {}
        for part in chunk.split(","):
            name, sep, value = part.partition("=")
            if not sep or name not in QUERY_FIELDS or name in fields or not value:
                raise ValueError(ERROR)
            fields[name] = value
        if len(fields) != len(QUERY_FIELDS):
            raise ValueError(ERROR)
        rtype = fields["rtype"]
        if rtype not in TYPES:
            raise ValueError(ERROR)
        if not CLIENT.fullmatch(fields["client"]):
            raise ValueError(ERROR)
        queries.append(
            {
                "id": _int(fields["id"], 0, 65535),
                "name": canonical_name(fields["name"]),
                "rtype": rtype,
                "len": _int(fields["len"], 1, MAX_WIRE),
                "client": fields["client"],
            }
        )
    if not 1 <= len(queries) <= MAX_QUERIES:
        raise ValueError(ERROR)
    ids = [query["id"] for query in queries]
    if any(prev >= curr for prev, curr in zip(ids, ids[1:])):
        raise ValueError(ERROR)
    return tuple(queries)


def classify(query):
    """Return the bulk flag, the label count and the depth of one question."""
    labels = query["name"].count(".") + 1
    return {
        "bulk": query["rtype"] not in SMALL_TYPES,
        "labels": labels,
        "deep": labels >= 3,
    }


def block_for(length):
    """Pick the smallest padding block that covers the length plus its prefix."""
    need = length + 2
    for block in BLOCKS:
        if need <= block:
            return block
    return BULK_FLOOR * ((need + BULK_FLOOR - 1) // BULK_FLOOR)


def plan_target(query, history):
    """Choose one target block, reusing a recorded target when there is one."""
    key = query["name"] + "/" + query["rtype"]
    if key in history:
        target = int(history[key])
        if target < query["len"] + 2:
            return {"target": 0, "source": "", "reason": "stale_target"}
        return {"target": target, "source": "history", "reason": ""}
    target = block_for(query["len"])
    if classify(query)["bulk"] and target < BULK_FLOOR:
        target = BULK_FLOOR
    return {"target": target, "source": "block", "reason": ""}


def plan_stream(queries, history):
    """Close the target blocks over the stream, reusing earlier decisions."""
    seen = dict(history or {})
    targets = []
    for query in queries:
        planned = plan_target(query, seen)
        if planned["reason"]:
            return {
                "state": "rejected",
                "reason": planned["reason"],
                "targets": (),
                "total": 0,
                "history": {},
            }
        seen[query["name"] + "/" + query["rtype"]] = planned["target"]
        targets.append(planned["target"])
    return {
        "state": "ok",
        "reason": "",
        "targets": tuple(targets),
        "total": sum(targets),
        "history": seen,
    }


def apply_policy(queries, targets, policy, allocated):
    """Apply the per query pad cap and the stream budget."""
    cap = int(policy.get("cap", 512))
    budget = int(policy.get("budget", 4096))
    total = 0
    for query, target in zip(queries, targets):
        pad = target - query["len"] - 2
        if pad > cap:
            return {"state": "rejected", "reason": "cap_exceeded", "total": 0}
        total += target
    if allocated + total > budget:
        return {"state": "rejected", "reason": "budget_exceeded", "total": 0}
    return {"state": "ok", "reason": "", "total": total}


def _reject(result, stage, reason, state):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        targets=(),
        total=0,
        next_state=_summary(state),
    )
    return result


def process_stream(text, policy=None, state=None):
    """Walk parse, classify, pad, policy and emit for one query stream."""
    policy = dict(policy or {})
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "targets": (),
        "total": 0,
        "next_state": _summary(state),
    }
    try:
        queries = parse_stream(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_stream", state)
    kinds = [classify(query) for query in queries]
    for query, kind in zip(queries, kinds):
        if query["rtype"] == "NS" and kind["labels"] < 3:
            return _reject(result, "classify", "ns_too_shallow", state)
    planned = plan_stream(queries, dict(_summary(state).get("history", {})))
    if planned["state"] != "ok":
        return _reject(result, "pad", planned["reason"], state)
    try:
        decided = apply_policy(
            queries, planned["targets"], policy, int(_summary(state).get("allocated", 0))
        )
    except (TypeError, ValueError):
        return _reject(result, "policy", "bad_policy", state)
    if decided["state"] != "ok":
        return _reject(result, "policy", decided["reason"], state)
    next_state = {
        "allocated": int(_summary(state).get("allocated", 0)) + decided["total"],
        "history": dict(planned["history"]),
        "count": int(_summary(state).get("count", 0)) + len(queries),
    }
    result.update(
        state="accepted",
        stage="emit",
        reason="",
        stages=list(STAGES),
        targets=planned["targets"],
        total=decided["total"],
        next_state=next_state,
    )
    return result