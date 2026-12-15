"""The policy bundle: the most dangerous input Panel accepts, so it is the most carefully handled.

A bad policy rolled out everywhere at once is how a blank field becomes a global outage (Google Cloud, June 2025: a policy change with blank
fields replicated worldwide in seconds and crash-looped the component that checks policy on every call). The rules here:

  1. SIGNED. A bundle is a JSON envelope signed with an Ed25519 key the enforcement point was told to trust. Unsigned or wrongly signed: rejected.
  2. STRICT. Exact key set, exact types, size cap, no null anywhere in the policy, then the engine's own strict policy parser. A blank field,
     a missing field, a wrong type, a truncated file: rejected, with the reason.
  3. NEVER CRASH, NEVER GO BLIND. `offer()` cannot raise. Whatever is wrong with the bytes, the enforcement point keeps serving the last good bundle.
  4. PROGRESSIVE. A bundle carries `rollout.percent`. Each enforcement point hashes its own id with the bundle's hash and activates the bundle only if it
     falls inside that percentage, so a bundle can reach 5% of points, then 50%, then all, and stops being served where it misbehaves.
  5. SELF-HEALING. `report_internal_error()` counts policy-evaluation crashes since a swap; after `demote_after` of them the enforcement point
     reverts to the last good bundle by itself.
  6. LOCAL AND LEASED. Nothing here talks to a network. The decision path never waits on a control plane: it reads two files. A bundle may carry `lease_seconds`;
     when the lease runs out without a renewal the point keeps enforcing the last good bundle and reports `stale` in `status()`. A lease never switches enforcement off.

Layout of the store directory: `active.json` (what is being enforced), `last_good.json` (the bundle before it), `rejected.log` (why bundles were refused).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

import yaml
from tenthlook_core import crypto

from panel_firewall.firewall.policy import Policy, parse_policy
from panel_firewall.firewall.types import FirewallError, canonical, sha256_hex

log = logging.getLogger("panel_firewall.bundle")

BUNDLE_TYPE = "panel.policy-bundle"
BUNDLE_FORMAT = 1
MAX_BYTES = 1 << 20
KEYS = {"type", "format", "bundle_version", "created", "lease_seconds", "policy_yaml", "policy_sha256", "rollout", "pubkey", "signature"}


class BundleRejected(Exception):
    """The bundle is not acceptable. The message is safe to show to an operator."""


def _no_nulls(v, path="policy"):
    if v is None:
        raise BundleRejected(f"{path} is blank (null); every field a policy sets must have a value")
    if isinstance(v, dict):
        for k, x in v.items():
            _no_nulls(x, f"{path}.{k}")
    elif isinstance(v, list):
        for i, x in enumerate(v):
            _no_nulls(x, f"{path}[{i}]")


def sign_bundle(policy_yaml: str, signing_seed: str, bundle_version: int, created: str, percent: int = 100, soak_seconds: int = 0, lease_seconds: int = 0) -> dict:
    body = {"type": BUNDLE_TYPE, "format": BUNDLE_FORMAT, "bundle_version": bundle_version, "created": created, "lease_seconds": lease_seconds, "policy_yaml": policy_yaml,
            "policy_sha256": sha256_hex(policy_yaml), "rollout": {"percent": percent, "soak_seconds": soak_seconds}, "pubkey": crypto.public_from_private(signing_seed)}
    return {**body, "signature": crypto.sign_bytes(signing_seed, canonical(body).encode())}


def check_bundle(data: bytes | str, trusted_pubkey: str, current_version: int = 0) -> tuple[Policy, dict]:
    """Everything that must be true of a bundle. Raises BundleRejected (and only that) with the first reason."""
    try:
        raw = data if isinstance(data, bytes) else data.encode("utf-8")
        if not raw or len(raw) > MAX_BYTES:
            raise BundleRejected(f"bundle is empty or larger than {MAX_BYTES} bytes")
        try:
            env = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError) as e:
            raise BundleRejected(f"not valid JSON (truncated or corrupt?): {type(e).__name__}") from e
        if not isinstance(env, dict):
            raise BundleRejected("bundle must be a JSON object")
        if set(env) != KEYS:
            raise BundleRejected(f"bundle fields wrong: missing {sorted(KEYS - set(env))}, unexpected {sorted(set(env) - KEYS)}")
        if env["type"] != BUNDLE_TYPE or env["format"] != BUNDLE_FORMAT:
            raise BundleRejected("not a panel.policy-bundle format 1")
        for k in ("created", "policy_yaml", "policy_sha256", "pubkey", "signature"):
            if not isinstance(env[k], str) or not env[k]:
                raise BundleRejected(f"{k} must be a non-empty string")
        if isinstance(env["bundle_version"], bool) or not isinstance(env["bundle_version"], int) or env["bundle_version"] < 1:
            raise BundleRejected("bundle_version must be an integer >= 1")
        if isinstance(env["lease_seconds"], bool) or not isinstance(env["lease_seconds"], int) or env["lease_seconds"] < 0:
            raise BundleRejected("lease_seconds must be an integer >= 0 (0 = no lease)")
        ro = env["rollout"]
        if not (isinstance(ro, dict) and set(ro) == {"percent", "soak_seconds"}
                and all(isinstance(ro[k], int) and not isinstance(ro[k], bool) for k in ro) and 0 <= ro["percent"] <= 100 and ro["soak_seconds"] >= 0):
            raise BundleRejected("rollout must be {percent: 0..100, soak_seconds: >= 0}")
        if env["pubkey"] != trusted_pubkey:
            raise BundleRejected("signed by a key this enforcement point does not trust")
        body = {k: v for k, v in env.items() if k != "signature"}
        if not crypto.verify_bytes(trusted_pubkey, env["signature"], canonical(body).encode()):
            raise BundleRejected("signature does not verify (the bundle was altered, or is not from the trusted key)")
        if sha256_hex(env["policy_yaml"]) != env["policy_sha256"]:
            raise BundleRejected("policy text does not match its signed hash")
        if env["bundle_version"] < current_version:
            raise BundleRejected(f"bundle_version {env['bundle_version']} is older than the one in force ({current_version}); refusing a rollback by replay")
        try:
            doc = yaml.safe_load(env["policy_yaml"])
        except yaml.YAMLError as e:
            raise BundleRejected(f"policy is not valid YAML: {type(e).__name__}") from e
        if not isinstance(doc, dict):
            raise BundleRejected("policy must be a mapping")
        _no_nulls(doc)
        try:
            pol = parse_policy(doc, env["policy_sha256"])
        except FirewallError as e:
            raise BundleRejected(f"policy invalid: {e}") from e
        pol.text = env["policy_yaml"]
        return pol, env
    except BundleRejected:
        raise
    except Exception as e:      # nothing about a hostile or broken file may escape as a crash
        raise BundleRejected(f"bundle could not be processed ({type(e).__name__})") from e


def bucket(enforcement_point_id: str, policy_sha256: str) -> int:
    """0..99, stable for one (enforcement point, bundle) pair, and independent between bundles so the same points are not always first."""
    return int(hashlib.sha256(f"{enforcement_point_id}|{policy_sha256}".encode()).hexdigest()[:8], 16) % 100


@dataclass
class Offer:
    accepted: bool
    activated: bool
    reason: str
    serving_version: int


def _atomic_write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class BundleStore:
    def __init__(self, directory: str | Path, trusted_pubkey: str, enforcement_point_id: str, demote_after: int = 3):
        self.dir, self.trusted, self.ep, self.demote_after = Path(directory), trusted_pubkey, enforcement_point_id, demote_after
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._errors = 0
        self.policy: Policy | None = None
        self.version = 0
        self.on_change = None           # callable(Policy) the enforcement point sets to swap its live policy
        self._load_startup()

    # -- start-up: the newest valid of active / last_good; none = refuse to start (fail closed)
    def _read(self, name: str):
        try:
            return check_bundle((self.dir / name).read_bytes(), self.trusted, 0)
        except (OSError, BundleRejected) as e:
            if isinstance(e, BundleRejected):
                self._log_reject(name, str(e))
            return None

    def _load_startup(self) -> None:
        for name in ("active.json", "last_good.json"):
            got = self._read(name)
            if got:
                self.policy, env = got
                self.version = env["bundle_version"]
                return

    def require(self) -> Policy:
        if self.policy is None:
            raise FirewallError("no valid signed policy bundle is available (active.json and last_good.json are missing or invalid); refusing to start (fail closed)")
        return self.policy

    def _log_reject(self, what: str, why: str) -> None:
        log.error("policy bundle rejected (%s): %s; still serving version %s", what, why, self.version)
        try:
            with open(self.dir / "rejected.log", "a", encoding="utf-8") as f:
                f.write(json.dumps({"what": what, "why": why, "serving_version": self.version}) + "\n")
        except OSError:
            pass

    def status(self, now: float | None = None) -> dict:
        """Health of the bundle in force. `stale` is information only: a bundle whose lease ran out is STILL ENFORCED (the control plane being away must never change a
        decision, loosen enforcement or stop it); staleness is surfaced so a human can see that the point has not heard from its control plane."""
        import time as _t
        now = _t.time() if now is None else now
        try:
            age = max(0.0, now - (self.dir / "active.json").stat().st_mtime)
            env = json.loads((self.dir / "active.json").read_text())
            lease = int(env["lease_seconds"])
        except (OSError, ValueError, KeyError, TypeError):
            age, lease = 0.0, 0
        return {"version": self.version, "policy_sha256": self.policy.sha256 if self.policy else None, "age_seconds": round(age, 1),
                "lease_seconds": lease, "stale": bool(lease and age > lease), "enforcing": self.policy is not None}

    # -- an offered bundle. Never raises.
    def offer(self, data: bytes | str) -> Offer:
        with self._lock:
            try:
                pol, env = check_bundle(data, self.trusted, self.version)
            except BundleRejected as e:
                self._log_reject("offered", str(e))
                return Offer(False, False, str(e), self.version)
            except Exception as e:      # belt and braces: check_bundle already converts everything
                self._log_reject("offered", type(e).__name__)
                return Offer(False, False, f"internal error ({type(e).__name__})", self.version)
            if env["policy_sha256"] == (self.policy.sha256 if self.policy else None) and env["bundle_version"] == self.version:
                return Offer(True, False, "already in force", self.version)
            pct = env["rollout"]["percent"]
            if bucket(self.ep, env["policy_sha256"]) >= pct:
                return Offer(True, False, f"valid, but this enforcement point is outside the {pct}% rollout; staying on version {self.version}", self.version)
            try:
                raw = data if isinstance(data, bytes) else data.encode("utf-8")
                if (self.dir / "active.json").exists():
                    _atomic_write(self.dir / "last_good.json", (self.dir / "active.json").read_bytes())
                _atomic_write(self.dir / "active.json", raw)
            except OSError as e:
                self._log_reject("offered", f"could not store it ({type(e).__name__})")
                return Offer(False, False, "could not store the bundle", self.version)
            self.policy, self.version, self._errors = pol, env["bundle_version"], 0
            self._notify()
            return Offer(True, True, "activated", self.version)

    def _notify(self):
        if self.on_change and self.policy:
            try:
                self.on_change(self.policy)
            except Exception:
                log.exception("on_change failed")

    # -- runtime health: a policy that crashes evaluation is taken out
    def report_internal_error(self) -> bool:
        with self._lock:
            self._errors += 1
            if self._errors >= self.demote_after:
                return self.demote("policy evaluation crashed %d times since the swap" % self._errors)
            return False

    def demote(self, why: str) -> bool:
        with self._lock:
            got = self._read("last_good.json")
            if not got or got[1]["policy_sha256"] == (self.policy.sha256 if self.policy else None):
                return False
            self._log_reject("active", f"demoted: {why}")
            try:
                _atomic_write(self.dir / "active.json", (self.dir / "last_good.json").read_bytes())
            except OSError:
                pass
            self.policy, self.version, self._errors = got[0], got[1]["bundle_version"], 0
            self._notify()
            return True
