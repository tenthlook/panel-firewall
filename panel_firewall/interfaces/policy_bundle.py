"""Interface 1, policy bundle v1.0: policy goes in as a signed bundle (panel_firewall.firewall.bundle: format `panel.policy-bundle` 1), is validated strictly
and rolled out progressively, and the enforcement point keeps the last good one. `PolicySlot` is the in-process face of the same thing for a connector that has already
verified its own transport (Panel Cloud's signed envelope): it swaps in an already-parsed policy. Nothing here evaluates anything; the decision stays local."""
from __future__ import annotations

import logging

from panel_firewall.firewall.bundle import BUNDLE_FORMAT, BundleRejected, BundleStore, check_bundle, sign_bundle  # noqa: F401  (the public names)
from panel_firewall.firewall.policy import Policy, load_policy  # noqa: F401

VERSION = "1.0"
log = logging.getLogger("panel_firewall.interfaces")


class PolicySlot:
    def __init__(self, fw):
        self._fw = fw

    @property
    def sha256(self) -> str:
        return self._fw.policy.sha256

    @property
    def mode(self) -> str:
        return self._fw.mode

    def current(self) -> Policy:
        return self._fw.policy

    def install(self, pol: Policy, forced_shadow: bool = False) -> bool:
        """Swap the policy in force. Returns True when the content changed. Never blocks on, or calls out to, anything."""
        fw, old = self._fw, self._fw.policy
        fw.policy = pol
        for c in fw.connectors:
            if hasattr(c, "policy"):
                c.policy = pol
        fw.mode = "shadow" if forced_shadow else pol.mode
        return old is not pol and old.sha256 != pol.sha256
