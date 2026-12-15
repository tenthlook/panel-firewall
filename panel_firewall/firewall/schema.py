"""The version of the action-record (receipt detail) schema this build WRITES. See spec/SCHEMA.md for what each part means and the compatibility policy.

MAJOR.MINOR.PATCH. A field added -> MINOR. A field removed, renamed, retyped or hashed differently -> MAJOR. Wording only -> PATCH.
`tests/test_schema_freeze.py` fails if the fields this build can emit differ from spec/schema.history.json without a matching version bump.
"""
SCHEMA_VERSION = "1.2.0"
ACTION_CANON = "panel-json-1"        # how artifact_sha256 is computed from the tool call (SCHEMA.md section 2)
ACTOR_KEYS = ("agent_id", "on_behalf_of", "authority", "session_id", "attested")


def clean_actor(actor):
    """The actor object as recorded: only the documented keys, string values (attested is a bool), at most 256 characters each. None when absent or unusable."""
    if not isinstance(actor, dict):
        return None
    out = {}
    for k in ACTOR_KEYS:
        v = actor.get(k)
        if k == "attested":
            out[k] = v is True
        elif isinstance(v, str) and v:
            out[k] = v[:256]
    out.setdefault("attested", False)      # nothing in Panel authenticates this claim yet: it is evidence of what the caller said, not proof of who they are
    return out if len(out) > 1 else None
